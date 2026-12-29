package s3api

import (
	"encoding/base64"
	"encoding/xml"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"kumafs/internal/backend"
	"kumafs/internal/sigv4"
	"kumafs/internal/store"
	"kumafs/internal/vfs"
)

func (s *Server) handleListBuckets(w http.ResponseWriter, r *http.Request, p *vfs.Principal, reqID string) (int, string) {
	mounts, err := s.router.ListBuckets(r.Context(), p)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "InternalError", err.Error(), r.URL.Path, reqID)
		return http.StatusInternalServerError, "InternalError"
	}
	res := ListAllMyBucketsResult{
		Xmlns: s3XMLNS,
		Owner: Owner{ID: p.ID, DisplayName: p.Name},
	}
	for _, m := range mounts {
		res.Buckets.Bucket = append(res.Buckets.Bucket, BucketXML{
			Name:         m.Bucket,
			CreationDate: m.CreatedAt.UTC().Format(s3TimeFormat),
		})
	}
	s.writeXML(w, http.StatusOK, res)
	return http.StatusOK, ""
}

func (s *Server) handleHeadBucket(w http.ResponseWriter, r *http.Request, p *vfs.Principal, bucket, _ string) (int, string) {
	if _, err := s.router.Resolve(r.Context(), p, bucket, "", false); err != nil {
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
	region, _, _ := s.RuntimeSettings()
	w.Header().Set("x-amz-bucket-region", region)
	w.WriteHeader(http.StatusOK)
	return http.StatusOK, ""
}

func (s *Server) handleCreateBucket(w http.ResponseWriter, r *http.Request, p *vfs.Principal, bucket string, virtualHosted bool, reqID string) (int, string) {
	// Buckets in KumaFS are mapped via Mounts in WebAdmin. If already mounted & writable, return 200 OK idempotently.
	if _, err := s.router.Resolve(r.Context(), p, bucket, "", true); err == nil {
		loc := "/" + bucket
		if virtualHosted {
			loc = "/"
		}
		w.Header().Set("Location", loc)
		w.WriteHeader(http.StatusOK)
		return http.StatusOK, ""
	} else if !errors.Is(err, vfs.ErrNoSuchBucket) {
		return s.writeRouterErr(w, r, err, reqID)
	}
	s.writeError(w, http.StatusForbidden, "AccessDenied", "Create virtual buckets/mounts in the KumaFS WebAdmin console.", r.URL.Path, reqID)
	return http.StatusForbidden, "MountRequired"
}

func (s *Server) handleDeleteBucket(w http.ResponseWriter, r *http.Request, _ *vfs.Principal, _ string, reqID string) (int, string) {
	s.writeError(w, http.StatusForbidden, "AccessDenied", "Delete virtual buckets/mounts in the KumaFS WebAdmin console.", r.URL.Path, reqID)
	return http.StatusForbidden, "AdminOnly"
}

func (s *Server) handleGetBucketLocation(w http.ResponseWriter, r *http.Request, p *vfs.Principal, bucket, reqID string) (int, string) {
	if _, err := s.router.Resolve(r.Context(), p, bucket, "", false); err != nil {
		return s.writeRouterErr(w, r, err, reqID)
	}
	region, _, _ := s.RuntimeSettings()
	if region == "us-east-1" {
		region = ""
	}
	s.writeXML(w, http.StatusOK, LocationConstraint{
		Xmlns:  s3XMLNS,
		Region: region,
	})
	return http.StatusOK, ""
}

func (s *Server) handleGetBucketCORS(w http.ResponseWriter, r *http.Request, p *vfs.Principal, bucket, reqID string) (int, string) {
	if _, err := s.router.Resolve(r.Context(), p, bucket, "", false); err != nil {
		return s.writeRouterErr(w, r, err, reqID)
	}
	corsXML, err := s.store.GetBucketCORS(r.Context(), bucket)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.writeError(w, http.StatusNotFound, "NoSuchCORSConfiguration", "The CORS configuration does not exist", r.URL.Path, reqID)
			return http.StatusNotFound, "NoSuchCORSConfiguration"
		}
		s.writeError(w, http.StatusInternalServerError, "InternalError", err.Error(), r.URL.Path, reqID)
		return http.StatusInternalServerError, "InternalError"
	}
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(corsXML))
	return http.StatusOK, ""
}

func (s *Server) handlePutBucketCORS(w http.ResponseWriter, r *http.Request, p *vfs.Principal, bucket, reqID string) (int, string) {
	if _, err := s.router.Resolve(r.Context(), p, bucket, "", true); err != nil {
		return s.writeRouterErr(w, r, err, reqID)
	}
	body, err := readAndVerifyBody(r, 1024*1024)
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
	var cfg CORSConfiguration
	if err := xml.Unmarshal(body, &cfg); err != nil {
		s.writeError(w, http.StatusBadRequest, "MalformedXML", "invalid CORS XML: "+err.Error(), r.URL.Path, reqID)
		return http.StatusBadRequest, "MalformedXML"
	}
	if err := s.store.PutBucketCORS(r.Context(), bucket, string(body)); err != nil {
		s.writeError(w, http.StatusInternalServerError, "InternalError", err.Error(), r.URL.Path, reqID)
		return http.StatusInternalServerError, "InternalError"
	}
	w.WriteHeader(http.StatusOK)
	return http.StatusOK, ""
}

func (s *Server) handleDeleteBucketCORS(w http.ResponseWriter, r *http.Request, p *vfs.Principal, bucket, reqID string) (int, string) {
	if _, err := s.router.Resolve(r.Context(), p, bucket, "", true); err != nil {
		return s.writeRouterErr(w, r, err, reqID)
	}
	_ = s.store.DeleteBucketCORS(r.Context(), bucket)
	w.WriteHeader(http.StatusNoContent)
	return http.StatusNoContent, ""
}

func (s *Server) handleListObjects(w http.ResponseWriter, r *http.Request, p *vfs.Principal, bucket, reqID string) (int, string) {
	q := r.URL.Query()
	isV2 := q.Get("list-type") == "2"
	prefix := q.Get("prefix")
	delimiter := q.Get("delimiter")
	encodeURL := strings.EqualFold(q.Get("encoding-type"), "url")
	encodeKey := func(s string) string {
		if !encodeURL {
			return s
		}
		// AWS encoding-type=url encodes segments while preserving "/"
		parts := strings.Split(s, "/")
		for i, p := range parts {
			parts[i] = url.QueryEscape(p)
		}
		return strings.Join(parts, "/")
	}
	maxKeys := 1000
	if mk := q.Get("max-keys"); mk != "" {
		if n, err := strconv.Atoi(mk); err == nil && n >= 0 && n <= 1000 {
			maxKeys = n
		}
	}

	// Fast path: native single-page cursor pagination for Google Drive on ListObjectsV2 delimiter="/".
	if isV2 && delimiter == "/" && (prefix == "" || strings.HasSuffix(prefix, "/")) && q.Get("start-after") == "" {
		contTok := q.Get("continuation-token")
		useNative := contTok == ""
		driveCursor := ""
		if contTok != "" {
			var derr error
			var isDrive bool
			driveCursor, isDrive, derr = s.decodeDriveContinuationToken(contTok, p.AccessKey, bucket, prefix)
			if derr != nil {
				s.writeError(w, http.StatusBadRequest, "InvalidArgument", derr.Error(), r.URL.Path, reqID)
				return http.StatusBadRequest, "InvalidArgument"
			}
			if isDrive {
				useNative = true
			}
		}
		if useNative {
			encodingType := ""
			if encodeURL {
				encodingType = "url"
			}
			if maxKeys == 0 {
				s.writeXML(w, http.StatusOK, ListBucketResultV2{
					Xmlns:             s3XMLNS,
					Name:              bucket,
					Prefix:            encodeKey(prefix),
					Delimiter:         delimiter,
					EncodingType:      encodingType,
					MaxKeys:           0,
					ContinuationToken: contTok,
				})
				return http.StatusOK, ""
			}
			resPage, perr := s.router.ListPage(r.Context(), p, bucket, strings.TrimSuffix(prefix, "/"), 1, maxKeys, driveCursor, "")
			if errors.Is(perr, backend.ErrNotFound) {
				s.writeXML(w, http.StatusOK, ListBucketResultV2{
					Xmlns:             s3XMLNS,
					Name:              bucket,
					Prefix:            encodeKey(prefix),
					Delimiter:         delimiter,
					EncodingType:      encodingType,
					KeyCount:          0,
					MaxKeys:           maxKeys,
					IsTruncated:       false,
					ContinuationToken: contTok,
				})
				return http.StatusOK, ""
			}
			if perr == nil {
				var objs []ObjectXML
				var cps []CommonPrefix
				for _, e := range resPage.Entries {
					if e.IsDir {
						cps = append(cps, CommonPrefix{Prefix: encodeKey(strings.TrimSuffix(e.Key, "/") + "/")})
					} else {
						objs = append(objs, ObjectXML{
							Key:          encodeKey(e.Key),
							LastModified: e.LastModified.UTC().Format(s3TimeFormat),
							ETag:         quoteETag(e.ETag),
							Size:         e.Size,
							StorageClass: "STANDARD",
						})
					}
				}
				out := ListBucketResultV2{
					Xmlns:             s3XMLNS,
					Name:              bucket,
					Prefix:            encodeKey(prefix),
					Delimiter:         delimiter,
					EncodingType:      encodingType,
					KeyCount:          len(objs) + len(cps),
					MaxKeys:           maxKeys,
					IsTruncated:       resPage.HasMore,
					ContinuationToken: contTok,
					Contents:          objs,
					CommonPrefixes:    cps,
				}
				if resPage.HasMore && resPage.NextCursor != "" {
					out.NextContinuationToken = s.encodeDriveContinuationToken(p.AccessKey, bucket, prefix, resPage.NextCursor)
				}
				s.writeXML(w, http.StatusOK, out)
				return http.StatusOK, ""
			}
			if !errors.Is(perr, backend.ErrNativePaginationUnsupported) {
				return s.writeRouterErr(w, r, perr, reqID)
			}
		}
	}

	objects, commonPrefixes, err := s.router.ListRecursive(r.Context(), p, bucket, prefix, delimiter)
	if err != nil {
		return s.writeRouterErr(w, r, err, reqID)
	}

	afterKey := ""
	if isV2 {
		if tok := q.Get("continuation-token"); tok != "" {
			if decoded, err := base64.StdEncoding.DecodeString(tok); err == nil {
				afterKey = string(decoded)
			}
		} else if sa := q.Get("start-after"); sa != "" {
			afterKey = sa
		}
	} else {
		afterKey = q.Get("marker")
	}

	var filteredObjs []ObjectXML
	var rawObjKeys []string
	for _, o := range objects {
		if afterKey != "" && o.Key <= afterKey {
			continue
		}
		rawObjKeys = append(rawObjKeys, o.Key)
		filteredObjs = append(filteredObjs, ObjectXML{
			Key:          encodeKey(o.Key),
			LastModified: o.LastModified.UTC().Format(s3TimeFormat),
			ETag:         quoteETag(o.ETag),
			Size:         o.Size,
			StorageClass: "STANDARD",
		})
	}

	var filteredCP []CommonPrefix
	var rawCPs []string
	for _, cp := range commonPrefixes {
		if afterKey != "" && cp <= afterKey {
			continue
		}
		rawCPs = append(rawCPs, cp)
		filteredCP = append(filteredCP, CommonPrefix{Prefix: encodeKey(cp)})
	}

	isTruncated := false
	nextMarker := ""
	if maxKeys == 0 {
		filteredObjs = nil
		filteredCP = nil
	} else if len(filteredObjs)+len(filteredCP) > maxKeys {
		isTruncated = true
		if len(filteredObjs) >= maxKeys {
			filteredObjs = filteredObjs[:maxKeys]
			filteredCP = nil
			nextMarker = rawObjKeys[maxKeys-1]
		} else {
			rem := maxKeys - len(filteredObjs)
			filteredCP = filteredCP[:rem]
			nextMarker = rawCPs[rem-1]
		}
	}

	encodingType := ""
	if encodeURL {
		encodingType = "url"
	}

	if isV2 {
		res := ListBucketResultV2{
			Xmlns:             s3XMLNS,
			Name:              bucket,
			Prefix:            encodeKey(prefix),
			Delimiter:         delimiter,
			EncodingType:      encodingType,
			KeyCount:          len(filteredObjs) + len(filteredCP),
			MaxKeys:           maxKeys,
			IsTruncated:       isTruncated,
			ContinuationToken: q.Get("continuation-token"),
			StartAfter:        q.Get("start-after"),
			Contents:          filteredObjs,
			CommonPrefixes:    filteredCP,
		}
		if isTruncated && nextMarker != "" {
			res.NextContinuationToken = base64.StdEncoding.EncodeToString([]byte(nextMarker))
		}
		s.writeXML(w, http.StatusOK, res)
		return http.StatusOK, ""
	}

	res := ListBucketResultV1{
		Xmlns:          s3XMLNS,
		Name:           bucket,
		Prefix:         encodeKey(prefix),
		Marker:         q.Get("marker"),
		Delimiter:      delimiter,
		EncodingType:   encodingType,
		MaxKeys:        maxKeys,
		IsTruncated:    isTruncated,
		Contents:       filteredObjs,
		CommonPrefixes: filteredCP,
	}
	if isTruncated {
		res.NextMarker = nextMarker
	}
	s.writeXML(w, http.StatusOK, res)
	return http.StatusOK, ""
}

func (s *Server) handleDeleteObjects(w http.ResponseWriter, r *http.Request, p *vfs.Principal, bucket, reqID string) (int, string) {
	body, err := readAndVerifyBody(r, 4*1024*1024)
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
	var req DeleteObjectsRequest
	if err := xml.Unmarshal(body, &req); err != nil {
		s.writeError(w, http.StatusBadRequest, "MalformedXML", "invalid Delete XML: "+err.Error(), r.URL.Path, reqID)
		return http.StatusBadRequest, "MalformedXML"
	}

	res := DeleteObjectsResult{Xmlns: s3XMLNS}
	var deletedKeys []string
	for _, item := range req.Objects {
		key := strings.TrimPrefix(item.Key, "/")
		if key == "" {
			continue
		}
		if err := s.router.DeleteS3Object(r.Context(), p, bucket, key, false); err != nil {
			code := "InternalError"
			if errors.Is(err, vfs.ErrForbidden) || errors.Is(err, vfs.ErrReadOnlyMount) {
				code = "AccessDenied"
			}
			res.Errors = append(res.Errors, DeleteError{Key: item.Key, Code: code, Message: err.Error()})
			continue
		}
		deletedKeys = append(deletedKeys, key)
		if !req.Quiet {
			res.Deleted = append(res.Deleted, DeletedObject{Key: item.Key})
		}
	}
	if len(deletedKeys) > 0 {
		s.router.PruneEmptyParents(r.Context(), p, bucket, deletedKeys)
	}
	s.writeXML(w, http.StatusOK, res)
	return http.StatusOK, ""
}
