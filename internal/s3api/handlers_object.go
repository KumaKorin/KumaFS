package s3api

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"kumafs/internal/backend"
	"kumafs/internal/sigv4"
	"kumafs/internal/vfs"
)

func (s *Server) handleHeadObject(w http.ResponseWriter, r *http.Request, p *vfs.Principal, bucket, key, reqID string) (int, string) {
	meta, err := s.router.Stat(r.Context(), p, bucket, key)
	if err != nil {
		if errors.Is(err, backend.ErrNotFound) {
			w.WriteHeader(http.StatusNotFound)
			return http.StatusNotFound, "NoSuchKey"
		}
		if errors.Is(err, vfs.ErrForbidden) {
			w.WriteHeader(http.StatusForbidden)
			return http.StatusForbidden, "AccessDenied"
		}
		if errors.Is(err, vfs.ErrNoSuchBucket) {
			w.WriteHeader(http.StatusNotFound)
			return http.StatusNotFound, "NoSuchBucket"
		}
		w.WriteHeader(http.StatusInternalServerError)
		return http.StatusInternalServerError, "InternalError"
	}
	if meta.IsDir {
		w.WriteHeader(http.StatusNotFound)
		return http.StatusNotFound, "NoSuchKey"
	}

	etagHdr := quoteETag(meta.ETag)
	if !etagMatches(r.Header.Get("If-Match"), etagHdr) {
		w.WriteHeader(http.StatusPreconditionFailed)
		return http.StatusPreconditionFailed, "PreconditionFailed"
	}
	if etagNoneMatchHit(r.Header.Get("If-None-Match"), etagHdr) {
		w.Header().Set("ETag", etagHdr)
		w.WriteHeader(http.StatusNotModified)
		return http.StatusNotModified, ""
	}

	ct := meta.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", strconv.FormatInt(meta.Size, 10))
	w.Header().Set("ETag", etagHdr)
	w.Header().Set("Last-Modified", meta.LastModified.UTC().Format(http.TimeFormat))
	w.Header().Set("Accept-Ranges", "bytes")
	w.WriteHeader(http.StatusOK)
	return http.StatusOK, ""
}

func (s *Server) handleGetObject(w http.ResponseWriter, r *http.Request, p *vfs.Principal, bucket, key, reqID string) (int, int64, string) {
	rangeStart, rangeEnd, hasRange, rangeErr := parseRangeHeader(r.Header.Get("Range"))
	if rangeErr != nil {
		s.writeError(w, http.StatusRequestedRangeNotSatisfiable, "InvalidRange", rangeErr.Error(), r.URL.Path, reqID)
		return http.StatusRequestedRangeNotSatisfiable, 0, "InvalidRange"
	}
	if !hasRange {
		rangeStart, rangeEnd = -1, -1
	}

	rc, meta, isPartial, contentRange, length, err := s.router.OpenStream(r.Context(), p, bucket, key, rangeStart, rangeEnd)
	if err != nil {
		switch {
		case errors.Is(err, backend.ErrNotFound), errors.Is(err, backend.ErrIsDir):
			s.writeError(w, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.", r.URL.Path, reqID)
			return http.StatusNotFound, 0, "NoSuchKey"
		case errors.Is(err, backend.ErrInvalidRange):
			if meta != nil {
				w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", meta.Size))
			}
			s.writeError(w, http.StatusRequestedRangeNotSatisfiable, "InvalidRange", "The requested range is not satisfiable", r.URL.Path, reqID)
			return http.StatusRequestedRangeNotSatisfiable, 0, "InvalidRange"
		default:
			st, code := s.writeRouterErr(w, r, err, reqID)
			return st, 0, code
		}
	}
	defer rc.Close()

	etagHdr := quoteETag(meta.ETag)
	if !etagMatches(r.Header.Get("If-Match"), etagHdr) {
		s.writeError(w, http.StatusPreconditionFailed, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold", r.URL.Path, reqID)
		return http.StatusPreconditionFailed, 0, "PreconditionFailed"
	}
	if etagNoneMatchHit(r.Header.Get("If-None-Match"), etagHdr) {
		w.Header().Set("ETag", etagHdr)
		w.WriteHeader(http.StatusNotModified)
		return http.StatusNotModified, 0, ""
	}

	q := r.URL.Query()
	ct := meta.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	streamReader := io.Reader(rc)
	if q.Get("response-content-type") == "" && backend.IsGenericContentType(ct) && !isPartial && length != 0 {
		var sniff [512]byte
		n, rerr := io.ReadFull(rc, sniff[:])
		if rerr != nil && !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF) {
			st, code := s.writeRouterErr(w, r, rerr, reqID)
			return st, 0, code
		}
		if n > 0 {
			if detected := http.DetectContentType(sniff[:n]); isSafeSniffedMediaType(detected) {
				ct = detected
			}
			streamReader = io.MultiReader(bytes.NewReader(sniff[:n]), rc)
		}
	}
	if override := q.Get("response-content-type"); override != "" {
		ct = override
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("ETag", etagHdr)
	w.Header().Set("Last-Modified", meta.LastModified.UTC().Format(http.TimeFormat))
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("X-Accel-Buffering", "no")

	if v := q.Get("response-content-disposition"); v != "" {
		w.Header().Set("Content-Disposition", v)
	}
	if v := q.Get("response-cache-control"); v != "" {
		w.Header().Set("Cache-Control", v)
	}
	if v := q.Get("response-content-encoding"); v != "" {
		w.Header().Set("Content-Encoding", v)
	}
	if v := q.Get("response-content-language"); v != "" {
		w.Header().Set("Content-Language", v)
	}
	if v := q.Get("response-expires"); v != "" {
		w.Header().Set("Expires", v)
	}

	status := http.StatusOK
	if isPartial {
		status = http.StatusPartialContent
		w.Header().Set("Content-Range", contentRange)
	}
	if length >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(length, 10))
	}

	transfer := s.router.Metrics().BeginTransfer("s3", "download", bucket, key, p.AccessKey)
	defer s.router.Metrics().EndTransfer(transfer)

	w.WriteHeader(status)
	sent := streamCopy(w, streamReader, transfer)
	return status, sent, ""
}

func isSafeSniffedMediaType(ct string) bool {
	base := strings.ToLower(strings.TrimSpace(ct))
	if semi := strings.IndexByte(base, ';'); semi >= 0 {
		base = strings.TrimSpace(base[:semi])
	}
	if strings.HasPrefix(base, "image/") && !strings.HasPrefix(base, "image/svg") {
		return true
	}
	return strings.HasPrefix(base, "video/") || strings.HasPrefix(base, "audio/") || base == "application/pdf"
}

func (s *Server) handlePutObject(w http.ResponseWriter, r *http.Request, p *vfs.Principal, bucket, key, reqID string) (int, int64, string) {
	if strings.HasSuffix(key, "/") {
		if err := s.router.Mkdir(r.Context(), p, bucket, strings.TrimSuffix(key, "/")); err != nil {
			st, code := s.writeRouterErr(w, r, err, reqID)
			return st, 0, code
		}
		w.Header().Set("ETag", `"d41d8cd98f00b204e9800998ecf8427e"`)
		w.WriteHeader(http.StatusOK)
		return http.StatusOK, 0, ""
	}

	ct := r.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}
	decodedLen := sigv4.DecodedContentLength(r)
	bodyReader := sigv4.WrapBody(r)
	pv, _ := bodyReader.(sigv4.PayloadVerifier)
	if decodedLen == 0 && pv != nil {
		if verr := pv.Verify(); verr != nil {
			s.writeError(w, http.StatusBadRequest, "XAmzContentSHA256Mismatch", verr.Error(), r.URL.Path, reqID)
			return http.StatusBadRequest, 0, "XAmzContentSHA256Mismatch"
		}
	}

	transfer := s.router.Metrics().BeginTransfer("s3", "upload", bucket, key, p.AccessKey)
	defer s.router.Metrics().EndTransfer(transfer)

	cr := &countingReader{r: bodyReader, transfer: transfer}
	meta, etag, err := s.router.PutStream(r.Context(), p, bucket, key, cr, decodedLen, ct, time.Now().UTC())
	if err == nil && pv != nil {
		if verr := pv.Verify(); verr != nil {
			_ = s.router.DeleteS3Object(r.Context(), p, bucket, key, true)
			err = verr
		}
	}
	if err != nil {
		if errors.Is(err, sigv4.ErrContentSHA256Mismatch) {
			s.writeError(w, http.StatusBadRequest, "XAmzContentSHA256Mismatch", err.Error(), r.URL.Path, reqID)
			return http.StatusBadRequest, cr.n, "XAmzContentSHA256Mismatch"
		}
		st, code := s.writeRouterErr(w, r, err, reqID)
		return st, cr.n, code
	}
	if etag == "" && meta != nil {
		etag = meta.ETag
	}
	w.Header().Set("ETag", quoteETag(etag))
	w.WriteHeader(http.StatusOK)
	return http.StatusOK, cr.n, ""
}

func (s *Server) handleCopyObject(w http.ResponseWriter, r *http.Request, p *vfs.Principal, dstBucket, dstKey, reqID string) (int, string) {
	srcBucket, srcKey, err := parseCopySource(r.Header.Get("X-Amz-Copy-Source"))
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", err.Error(), r.URL.Path, reqID)
		return http.StatusBadRequest, "InvalidArgument"
	}

	if strings.EqualFold(srcBucket, dstBucket) && strings.TrimPrefix(srcKey, "/") == strings.TrimPrefix(dstKey, "/") {
		meta, err := s.router.Stat(r.Context(), p, srcBucket, srcKey)
		if err != nil {
			if errors.Is(err, backend.ErrNotFound) {
				s.writeError(w, http.StatusNotFound, "NoSuchKey", "source object not found", r.URL.Path, reqID)
				return http.StatusNotFound, "NoSuchKey"
			}
			return s.writeRouterErr(w, r, err, reqID)
		}
		s.writeXML(w, http.StatusOK, CopyObjectResult{
			Xmlns:        s3XMLNS,
			ETag:         quoteETag(meta.ETag),
			LastModified: meta.LastModified.UTC().Format(s3TimeFormat),
		})
		return http.StatusOK, ""
	}

	copied, err := s.router.CopyObject(r.Context(), p, srcBucket, srcKey, dstBucket, dstKey)
	if err != nil {
		if errors.Is(err, backend.ErrNotFound) {
			s.writeError(w, http.StatusNotFound, "NoSuchKey", "source object not found", r.URL.Path, reqID)
			return http.StatusNotFound, "NoSuchKey"
		}
		return s.writeRouterErr(w, r, err, reqID)
	}
	s.writeXML(w, http.StatusOK, CopyObjectResult{
		Xmlns:        s3XMLNS,
		ETag:         quoteETag(copied.ETag),
		LastModified: copied.LastModified.UTC().Format(s3TimeFormat),
	})
	return http.StatusOK, ""
}

func (s *Server) handleDeleteObject(w http.ResponseWriter, r *http.Request, p *vfs.Principal, bucket, key, reqID string) (int, string) {
	if err := s.router.DeleteS3Object(r.Context(), p, bucket, key, true); err != nil {
		return s.writeRouterErr(w, r, err, reqID)
	}
	w.WriteHeader(http.StatusNoContent)
	return http.StatusNoContent, ""
}

func parseCopySource(raw string) (bucket, key string, err error) {
	if qIdx := strings.IndexByte(raw, '?'); qIdx >= 0 {
		raw = raw[:qIdx]
	}
	decoded, err := url.PathUnescape(raw)
	if err != nil {
		decoded = raw
	}
	b, k := parseBucketAndKey(decoded)
	if b == "" || k == "" {
		return "", "", fmt.Errorf("invalid x-amz-copy-source %q", raw)
	}
	return b, k, nil
}

// parseRangeHeader parses HTTP Range header "bytes=start-end", "bytes=start-", or "bytes=-suffix".
func parseRangeHeader(hdr string) (start, end int64, hasRange bool, err error) {
	hdr = strings.TrimSpace(hdr)
	if hdr == "" {
		return -1, -1, false, nil
	}
	if !strings.HasPrefix(strings.ToLower(hdr), "bytes=") {
		return -1, -1, false, fmt.Errorf("unsupported range unit")
	}
	spec := strings.TrimSpace(hdr[len("bytes="):])
	// Multi-range not needed; take first range
	if comma := strings.IndexByte(spec, ','); comma >= 0 {
		spec = strings.TrimSpace(spec[:comma])
	}
	dash := strings.IndexByte(spec, '-')
	if dash < 0 {
		return -1, -1, false, fmt.Errorf("invalid range syntax")
	}
	left := strings.TrimSpace(spec[:dash])
	right := strings.TrimSpace(spec[dash+1:])
	if left == "" && right == "" {
		return -1, -1, false, fmt.Errorf("empty range")
	}
	if left == "" {
		suf, e := strconv.ParseInt(right, 10, 64)
		if e != nil || suf <= 0 {
			return -1, -1, false, fmt.Errorf("invalid suffix range")
		}
		return -1, suf, true, nil
	}
	st, e := strconv.ParseInt(left, 10, 64)
	if e != nil || st < 0 {
		return -1, -1, false, fmt.Errorf("invalid range start")
	}
	if right == "" {
		return st, -1, true, nil
	}
	en, e := strconv.ParseInt(right, 10, 64)
	if e != nil || en < st {
		return -1, -1, false, fmt.Errorf("invalid range end")
	}
	return st, en, true, nil
}

func etagMatches(ifMatch, quotedETag string) bool {
	ifMatch = strings.TrimSpace(ifMatch)
	if ifMatch == "" || ifMatch == "*" {
		return true
	}
	target := strings.Trim(quotedETag, `"`)
	for _, cand := range strings.Split(ifMatch, ",") {
		if strings.Trim(strings.TrimSpace(cand), `"`) == target {
			return true
		}
	}
	return false
}

func etagNoneMatchHit(ifNoneMatch, quotedETag string) bool {
	ifNoneMatch = strings.TrimSpace(ifNoneMatch)
	if ifNoneMatch == "" {
		return false
	}
	if ifNoneMatch == "*" {
		return true
	}
	target := strings.Trim(quotedETag, `"`)
	for _, cand := range strings.Split(ifNoneMatch, ",") {
		if strings.Trim(strings.TrimSpace(cand), `"`) == target {
			return true
		}
	}
	return false
}

type countingReader struct {
	r        io.Reader
	transfer *vfs.ActiveTransfer
	n        int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.n += int64(n)
		c.transfer.AddBytes(int64(n))
	}
	return n, err
}

func streamCopy(w http.ResponseWriter, src io.Reader, transfer *vfs.ActiveTransfer) int64 {
	flusher, canFlush := w.(http.Flusher)
	buf := make([]byte, 64*1024)
	flushedFirst := false
	var total int64
	for {
		n, readErr := src.Read(buf)
		if n > 0 {
			total += int64(n)
			transfer.AddBytes(int64(n))
			if _, writeErr := w.Write(buf[:n]); writeErr != nil {
				return total
			}
			if canFlush && (!flushedFirst || n < len(buf)) {
				flusher.Flush()
				flushedFirst = true
			}
		}
		if readErr != nil {
			return total
		}
	}
}
