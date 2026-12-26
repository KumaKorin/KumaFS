package sigv4

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// ErrContentSHA256Mismatch indicates a non-chunked request body did not match X-Amz-Content-Sha256.
var ErrContentSHA256Mismatch = errors.New("the provided x-amz-content-sha256 does not match what was computed")

// PayloadVerifier validates request body integrity after reading completes.
type PayloadVerifier interface {
	Verify() error
}

// IsAWSChunked returns true if the request body uses AWS SigV4 streaming chunk encoding.
func IsAWSChunked(r *http.Request) bool {
	sha := r.Header.Get("X-Amz-Content-Sha256")
	if strings.HasPrefix(sha, "STREAMING-") {
		return true
	}
	ce := strings.ToLower(r.Header.Get("Content-Encoding"))
	return strings.Contains(ce, "aws-chunked")
}

// DecodedContentLength returns the real decoded payload length (or -1 if unknown).
func DecodedContentLength(r *http.Request) int64 {
	if IsAWSChunked(r) {
		if raw := r.Header.Get("X-Amz-Decoded-Content-Length"); raw != "" {
			if n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); err == nil {
				return n
			}
		}
		return -1
	}
	return r.ContentLength
}

// WrapBody wraps r.Body with an aws-chunked decoder or SHA-256 payload verifier when applicable.
func WrapBody(r *http.Request) io.Reader {
	headerSHA := strings.TrimSpace(r.Header.Get("X-Amz-Content-Sha256"))
	if strings.HasPrefix(headerSHA, "STREAMING-") {
		expectedLen := int64(-1)
		if raw := strings.TrimSpace(r.Header.Get("X-Amz-Decoded-Content-Length")); raw != "" {
			if n, err := strconv.ParseInt(raw, 10, 64); err == nil && n >= 0 {
				expectedLen = n
			}
		}
		return newAWSChunkedReaderWithLimit(r.Body, expectedLen)
	}
	expected := headerSHA
	if expected == "" {
		expected = strings.TrimSpace(r.URL.Query().Get("X-Amz-Content-Sha256"))
	}
	if expected == "" || strings.EqualFold(expected, UnsignedPayload) {
		return r.Body
	}
	if !isSHA256Hex(expected) {
		return &errReader{err: ErrContentSHA256Mismatch}
	}
	return newSHA256VerifyReader(r.Body, expected, r.ContentLength)
}

type errReader struct{ err error }

func (e *errReader) Read(_ []byte) (int, error) { return 0, e.err }
func (e *errReader) Verify() error              { return e.err }

func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

type sha256VerifyReader struct {
	r           io.Reader
	h           hash.Hash
	expected    string
	expectedLen int64
	total       int64
	verified    bool
	verifyErr   error
}

func newSHA256VerifyReader(r io.Reader, expectedHex string, contentLen int64) *sha256VerifyReader {
	return &sha256VerifyReader{
		r:           r,
		h:           sha256.New(),
		expected:    strings.ToLower(expectedHex),
		expectedLen: contentLen,
	}
}

func (s *sha256VerifyReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if n > 0 {
		_, _ = s.h.Write(p[:n])
		s.total += int64(n)
	}
	if err == io.EOF || (err == nil && s.expectedLen >= 0 && s.total == s.expectedLen) {
		if verr := s.Verify(); verr != nil {
			return n, verr
		}
	}
	return n, err
}

func (s *sha256VerifyReader) Verify() error {
	if s.verified {
		return s.verifyErr
	}
	s.verified = true
	got := hex.EncodeToString(s.h.Sum(nil))
	if !hmac.Equal([]byte(got), []byte(s.expected)) {
		s.verifyErr = ErrContentSHA256Mismatch
	}
	return s.verifyErr
}

type awsChunkedReader struct {
	br          *bufio.Reader
	remaining   int64
	decoded     int64
	maxDecoded  int64 // >= 0 enforces X-Amz-Decoded-Content-Length
	eof         bool
}

func NewAWSChunkedReader(r io.Reader) io.Reader {
	return newAWSChunkedReaderWithLimit(r, -1)
}

func newAWSChunkedReaderWithLimit(r io.Reader, maxDecoded int64) io.Reader {
	return &awsChunkedReader{
		br:         bufio.NewReaderSize(r, 64*1024),
		maxDecoded: maxDecoded,
	}
}

const (
	maxChunkHeaderLineBytes = 8 * 1024
	maxChunkTrailerLines    = 64
)

func readLineBounded(br *bufio.Reader, maxBytes int) (string, error) {
	var buf []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(buf)+len(frag) > maxBytes {
			return "", fmt.Errorf("aws-chunked line exceeds maximum length (%d bytes)", maxBytes)
		}
		buf = append(buf, frag...)
		if err == bufio.ErrBufferFull {
			continue
		}
		return string(buf), err
	}
}

func (c *awsChunkedReader) Read(p []byte) (int, error) {
	if c.eof {
		return 0, io.EOF
	}
	if c.remaining == 0 {
		line, err := readLineBounded(c.br, maxChunkHeaderLineBytes)
		if err != nil {
			if err == io.EOF && strings.TrimSpace(line) == "" {
				c.eof = true
				return 0, io.EOF
			}
			return 0, fmt.Errorf("read aws-chunked header: %w", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if semi := strings.IndexByte(line, ';'); semi >= 0 {
			line = line[:semi]
		}
		chunkSize, err := strconv.ParseInt(strings.TrimSpace(line), 16, 64)
		if err != nil || chunkSize < 0 {
			return 0, fmt.Errorf("invalid aws-chunked size %q: %w", line, err)
		}
		if chunkSize == 0 {
			for i := 0; i < maxChunkTrailerLines; i++ {
				tline, terr := readLineBounded(c.br, maxChunkHeaderLineBytes)
				if terr != nil {
					if terr == io.EOF {
						break
					}
					return 0, fmt.Errorf("read aws-chunked trailer: %w", terr)
				}
				if strings.TrimRight(tline, "\r\n") == "" {
					break
				}
			}
			c.eof = true
			return 0, io.EOF
		}
		c.remaining = chunkSize
	}

	toRead := int64(len(p))
	if toRead > c.remaining {
		toRead = c.remaining
	}
	n, err := c.br.Read(p[:toRead])
	c.remaining -= int64(n)
	c.decoded += int64(n)
	if c.maxDecoded >= 0 && c.decoded > c.maxDecoded {
		return n, fmt.Errorf("aws-chunked payload exceeds x-amz-decoded-content-length (%d)", c.maxDecoded)
	}
	if c.remaining == 0 && err == nil {
		if cr, rerr := c.br.ReadByte(); rerr == nil && cr == '\r' {
			_, _ = c.br.ReadByte()
		}
	}
	return n, err
}
