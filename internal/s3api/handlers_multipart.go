package s3api

import (
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"kumafs/internal/backend"
	"kumafs/internal/ratelimit"
	"kumafs/internal/sigv4"
	"kumafs/internal/store"
	"kumafs/internal/uploader"
	"kumafs/internal/vfs"
)

func (s *Server) handleCreateMultipartUpload(w http.ResponseWriter, r *http.Request, p *vfs.Principal, bucket, key, reqID string) (int, string) {
	uploadID, err := s.uploader.CreateMultipartUpload(r.Context(), p, bucket, key, r.Header.Get("Content-Type"))
	if err != nil {
		return s.writeRouterErr(w, r, err, reqID)
	}
	s.writeXML(w, http.StatusOK, InitiateMultipartUploadResult{
		Xmlns:    s3XMLNS,
		Bucket:   bucket,
		Key:      key,
		UploadID: uploadID,
	})
	return http.StatusOK, ""
}

func (s *Server) handleUploadPart(w http.ResponseWriter, r *http.Request, p *vfs.Principal, bucket, key, uploadID, reqID string) (int, int64, string) {
	partNumStr := r.URL.Query().Get("partNumber")
	partNumber, err := strconv.Atoi(partNumStr)
	if err != nil || partNumber < 1 || partNumber > 10000 {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid partNumber", r.URL.Path, reqID)
		return http.StatusBadRequest, 0, "InvalidArgument"
	}

	if srcRaw := r.Header.Get("X-Amz-Copy-Source"); srcRaw != "" {
		st, msg := s.handleUploadPartCopy(w, r, p, uploadID, partNumber, srcRaw, reqID)
		return st, 0, msg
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
	transfer := s.router.Metrics().BeginTransfer("s3", "upload", bucket, fmt.Sprintf("%s#part%d", key, partNumber), p.AccessKey)
	defer s.router.Metrics().EndTransfer(transfer)
	cr := &countingReader{r: bodyReader, transfer: transfer}

	etag, err := s.uploader.UploadPart(r.Context(), p, uploadID, partNumber, cr, decodedLen)
	if err == nil && pv != nil {
		if verr := pv.Verify(); verr != nil {
			err = verr
		}
	}
	if err != nil {
		switch {
		case errors.Is(err, sigv4.ErrContentSHA256Mismatch):
			s.writeError(w, http.StatusBadRequest, "XAmzContentSHA256Mismatch", err.Error(), r.URL.Path, reqID)
			return http.StatusBadRequest, cr.n, "XAmzContentSHA256Mismatch"
		case errors.Is(err, uploader.ErrUploadNotFound):
			s.writeError(w, http.StatusNotFound, "NoSuchUpload", "The specified upload does not exist.", r.URL.Path, reqID)
			return http.StatusNotFound, cr.n, "NoSuchUpload"
		case errors.Is(err, store.ErrTempDiskFull):
			s.writeError(w, http.StatusServiceUnavailable, "SlowDown", "Temporary spool disk quota reached; please retry shortly.", r.URL.Path, reqID)
			return http.StatusServiceUnavailable, cr.n, "SlowDown"
		case errors.Is(err, uploader.ErrInvalidPart):
			s.writeError(w, http.StatusBadRequest, "InvalidArgument", err.Error(), r.URL.Path, reqID)
			return http.StatusBadRequest, cr.n, "InvalidArgument"
		case errors.Is(err, uploader.ErrAlreadyFlushedDiff):
			s.writeError(w, http.StatusConflict, "InvalidPart", err.Error(), r.URL.Path, reqID)
			return http.StatusConflict, cr.n, "InvalidPart"
		default:
			st, code := s.writeRouterErr(w, r, err, reqID)
			return st, cr.n, code
		}
	}

	w.Header().Set("ETag", quoteETag(etag))
	w.WriteHeader(http.StatusOK)
	return http.StatusOK, cr.n, ""
}

func (s *Server) handleUploadPartCopy(w http.ResponseWriter, r *http.Request, p *vfs.Principal, uploadID string, partNumber int, srcRaw, reqID string) (int, string) {
	srcBucket, srcKey, err := parseCopySource(srcRaw)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", err.Error(), r.URL.Path, reqID)
		return http.StatusBadRequest, "InvalidArgument"
	}

	rangeStart, rangeEnd, hasRange, rangeErr := parseRangeHeader(r.Header.Get("X-Amz-Copy-Source-Range"))
	if rangeErr != nil {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", rangeErr.Error(), r.URL.Path, reqID)
		return http.StatusBadRequest, "InvalidArgument"
	}
	if !hasRange {
		rangeStart, rangeEnd = -1, -1
	}

	rc, meta, _, _, length, err := s.router.OpenStream(r.Context(), p, srcBucket, srcKey, rangeStart, rangeEnd)
	if err != nil {
		if errors.Is(err, backend.ErrNotFound) {
			s.writeError(w, http.StatusNotFound, "NoSuchKey", "source object not found", r.URL.Path, reqID)
			return http.StatusNotFound, "NoSuchKey"
		}
		return s.writeRouterErr(w, r, err, reqID)
	}
	defer rc.Close()

	etag, err := s.uploader.UploadPart(r.Context(), p, uploadID, partNumber, rc, length)
	if err != nil {
		switch {
		case errors.Is(err, uploader.ErrUploadNotFound):
			s.writeError(w, http.StatusNotFound, "NoSuchUpload", "The specified upload does not exist.", r.URL.Path, reqID)
			return http.StatusNotFound, "NoSuchUpload"
		case errors.Is(err, store.ErrTempDiskFull):
			s.writeError(w, http.StatusServiceUnavailable, "SlowDown", "Temporary spool disk quota reached; please retry shortly.", r.URL.Path, reqID)
			return http.StatusServiceUnavailable, "SlowDown"
		case errors.Is(err, uploader.ErrInvalidPart):
			s.writeError(w, http.StatusBadRequest, "InvalidArgument", err.Error(), r.URL.Path, reqID)
			return http.StatusBadRequest, "InvalidArgument"
		case errors.Is(err, uploader.ErrAlreadyFlushedDiff):
			s.writeError(w, http.StatusConflict, "InvalidPart", err.Error(), r.URL.Path, reqID)
			return http.StatusConflict, "InvalidPart"
		default:
			return s.writeRouterErr(w, r, err, reqID)
		}
	}

	s.writeXML(w, http.StatusOK, struct {
		XMLName      xml.Name `xml:"CopyPartResult"`
		Xmlns        string   `xml:"xmlns,attr"`
		ETag         string   `xml:"ETag"`
		LastModified string   `xml:"LastModified"`
	}{
		Xmlns:        s3XMLNS,
		ETag:         quoteETag(etag),
		LastModified: meta.LastModified.UTC().Format(s3TimeFormat),
	})
	return http.StatusOK, ""
}

func (s *Server) handleCompleteMultipartUpload(w http.ResponseWriter, r *http.Request, p *vfs.Principal, bucket, key string, virtualHosted bool, uploadID, reqID string) (int, string) {
	body, err := readAndVerifyBody(r, 8*1024*1024)
	if err != nil {
		if errors.Is(err, sigv4.ErrContentSHA256Mismatch) {
			s.writeError(w, http.StatusBadRequest, "XAmzContentSHA256Mismatch", err.Error(), r.URL.Path, reqID)
			return http.StatusBadRequest, "XAmzContentSHA256Mismatch"
		}
		if errors.Is(err, errBodyTooLarge) {
			s.writeError(w, http.StatusRequestEntityTooLarge, "EntityTooLarge", err.Error(), r.URL.Path, reqID)
			return http.StatusRequestEntityTooLarge, "EntityTooLarge"
		}
		s.writeError(w, http.StatusBadRequest, "MalformedXML", err.Error(), r.URL.Path, reqID)
		return http.StatusBadRequest, "MalformedXML"
	}
	var req CompleteMultipartUploadRequest
	if err := xml.Unmarshal(body, &req); err != nil {
		s.writeError(w, http.StatusBadRequest, "MalformedXML", "invalid CompleteMultipartUpload XML: "+err.Error(), r.URL.Path, reqID)
		return http.StatusBadRequest, "MalformedXML"
	}

	parts := make([]uploader.CompletePartInput, 0, len(req.Parts))
	for _, item := range req.Parts {
		parts = append(parts, uploader.CompletePartInput{
			PartNumber: item.PartNumber,
			ETag:       item.ETag,
		})
	}

	etag, _, err := s.uploader.CompleteMultipartUpload(r.Context(), p, uploadID, parts)
	if err != nil {
		switch {
		case errors.Is(err, uploader.ErrUploadNotFound):
			s.writeError(w, http.StatusNotFound, "NoSuchUpload", "The specified upload does not exist.", r.URL.Path, reqID)
			return http.StatusNotFound, "NoSuchUpload"
		case errors.Is(err, uploader.ErrInvalidPart), errors.Is(err, uploader.ErrPartETagMismatch):
			s.writeError(w, http.StatusBadRequest, "InvalidPart", err.Error(), r.URL.Path, reqID)
			return http.StatusBadRequest, "InvalidPart"
		default:
			return s.writeRouterErr(w, r, err, reqID)
		}
	}

	scheme := "http"
	if ratelimit.IsHTTPS(r, s.trustedProxies) {
		scheme = "https"
	}
	location := fmt.Sprintf("%s://%s/%s/%s", scheme, r.Host, bucket, key)
	if virtualHosted {
		location = fmt.Sprintf("%s://%s/%s", scheme, r.Host, key)
	}

	s.writeXML(w, http.StatusOK, CompleteMultipartUploadResult{
		Xmlns:    s3XMLNS,
		Location: location,
		Bucket:   bucket,
		Key:      key,
		ETag:     quoteETag(etag),
	})
	return http.StatusOK, ""
}

func (s *Server) handleAbortMultipartUpload(w http.ResponseWriter, r *http.Request, p *vfs.Principal, _, _, uploadID, reqID string) (int, string) {
	if err := s.uploader.AbortMultipartUpload(r.Context(), p, uploadID); err != nil {
		if errors.Is(err, uploader.ErrUploadNotFound) {
			s.writeError(w, http.StatusNotFound, "NoSuchUpload", "The specified upload does not exist.", r.URL.Path, reqID)
			return http.StatusNotFound, "NoSuchUpload"
		}
		return s.writeRouterErr(w, r, err, reqID)
	}
	w.WriteHeader(http.StatusNoContent)
	return http.StatusNoContent, ""
}

func (s *Server) handleListParts(w http.ResponseWriter, r *http.Request, p *vfs.Principal, _, _, uploadID, reqID string) (int, string) {
	u, parts, err := s.uploader.ListParts(r.Context(), p, uploadID)
	if err != nil {
		if errors.Is(err, uploader.ErrUploadNotFound) {
			s.writeError(w, http.StatusNotFound, "NoSuchUpload", "The specified upload does not exist.", r.URL.Path, reqID)
			return http.StatusNotFound, "NoSuchUpload"
		}
		return s.writeRouterErr(w, r, err, reqID)
	}

	q := r.URL.Query()
	marker, _ := strconv.Atoi(q.Get("part-number-marker"))
	maxParts := 1000
	if mp, err := strconv.Atoi(q.Get("max-parts")); err == nil && mp > 0 && mp <= 1000 {
		maxParts = mp
	}

	var out []PartXML
	for _, item := range parts {
		if item.PartNumber <= marker {
			continue
		}
		out = append(out, PartXML{
			PartNumber:   item.PartNumber,
			LastModified: item.UpdatedAt.UTC().Format(s3TimeFormat),
			ETag:         quoteETag(item.ETag),
			Size:         item.Size,
		})
	}

	isTruncated := false
	nextMarker := 0
	if len(out) > maxParts {
		isTruncated = true
		out = out[:maxParts]
		nextMarker = out[len(out)-1].PartNumber
	}

	s.writeXML(w, http.StatusOK, ListPartsResult{
		Xmlns:                s3XMLNS,
		Bucket:               u.Bucket,
		Key:                  u.ObjectKey,
		UploadID:             u.UploadID,
		StorageClass:         "STANDARD",
		PartNumberMarker:     marker,
		NextPartNumberMarker: nextMarker,
		MaxParts:             maxParts,
		IsTruncated:          isTruncated,
		Parts:                out,
	})
	return http.StatusOK, ""
}

func (s *Server) handleListMultipartUploads(w http.ResponseWriter, r *http.Request, p *vfs.Principal, bucket, reqID string) (int, string) {
	prefix := r.URL.Query().Get("prefix")
	uploads, err := s.uploader.ListUploads(r.Context(), p, bucket, prefix)
	if err != nil {
		return s.writeRouterErr(w, r, err, reqID)
	}
	res := ListMultipartUploadsResult{
		Xmlns:      s3XMLNS,
		Bucket:     bucket,
		Prefix:     prefix,
		MaxUploads: 1000,
	}
	for _, u := range uploads {
		res.Uploads = append(res.Uploads, UploadItemXML{
			Key:          u.ObjectKey,
			UploadID:     u.UploadID,
			StorageClass: "STANDARD",
			Initiated:    u.CreatedAt.UTC().Format(s3TimeFormat),
		})
	}
	s.writeXML(w, http.StatusOK, res)
	return http.StatusOK, ""
}
