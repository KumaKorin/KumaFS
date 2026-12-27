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
		var sc *StreamSignContext
		if headerSHA == "STREAMING-AWS4-HMAC-SHA256-PAYLOAD" {
			sc = StreamSignContextFromRequest(r)
		}
		return newAWSChunkedReaderWithOptions(r.Body, expectedLen, sc)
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

const emptyPayloadSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

type awsChunkedReader struct {
	br           *bufio.Reader
	remaining    int64
	decoded      int64
	maxDecoded   int64 // >= 0 enforces X-Amz-Decoded-Content-Length
	eof          bool
	verifyErr    error
	streamCtx    *StreamSignContext
	prevSig      string
	curChunkSig  string
	curChunkHash hash.Hash
}

func NewAWSChunkedReader(r io.Reader) io.Reader {
	return newAWSChunkedReaderWithOptions(r, -1, nil)
}

func newAWSChunkedReaderWithOptions(r io.Reader, maxDecoded int64, sc *StreamSignContext) io.Reader {
	cr := &awsChunkedReader{
		br:         bufio.NewReaderSize(r, 64*1024),
		maxDecoded: maxDecoded,
		streamCtx:  sc,
	}
	if sc != nil {
		cr.prevSig = strings.ToLower(sc.PrevSig)
	}
	return cr
}

func (c *awsChunkedReader) Verify() error {
	if !c.eof {
		if c.verifyErr != nil {
			return c.verifyErr
		}
		return io.ErrUnexpectedEOF
	}
	return c.verifyErr
}

func computeChunkSignature(sc *StreamSignContext, prevSig, chunkSHA256 string) string {
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256-PAYLOAD",
		sc.AmzDate,
		sc.Scope,
		prevSig,
		emptyPayloadSHA256,
		chunkSHA256,
	}, "\n")
	return hex.EncodeToString(hmacSHA256(sc.SigningKey, stringToSign))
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

func (c *awsChunkedReader) fail(err error) (int, error) {
	if c.verifyErr == nil {
		c.verifyErr = err
	}
	return 0, c.verifyErr
}

func (c *awsChunkedReader) Read(p []byte) (int, error) {
	if c.eof {
		if c.verifyErr != nil {
			return 0, c.verifyErr
		}
		return 0, io.EOF
	}
	if c.verifyErr != nil {
		return 0, c.verifyErr
	}
	if c.remaining == 0 {
		line, err := readLineBounded(c.br, maxChunkHeaderLineBytes)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return c.fail(io.ErrUnexpectedEOF)
			}
			return c.fail(fmt.Errorf("read aws-chunked header: %w", err))
		}
		line = strings.TrimRight(line, "\r\n")
		chunkSig := ""
		sizePart := line
		if semi := strings.IndexByte(line, ';'); semi >= 0 {
			sizePart = line[:semi]
			for _, ext := range strings.Split(line[semi+1:], ";") {
				ext = strings.TrimSpace(ext)
				if strings.HasPrefix(ext, "chunk-signature=") {
					chunkSig = strings.ToLower(strings.TrimPrefix(ext, "chunk-signature="))
				}
			}
		}
		chunkSize, err := strconv.ParseInt(strings.TrimSpace(sizePart), 16, 64)
		if err != nil || chunkSize < 0 {
			return c.fail(fmt.Errorf("invalid aws-chunked size %q: %w", sizePart, err))
		}
		if c.streamCtx != nil {
			if chunkSig == "" {
				return c.fail(ErrSignatureMismatch)
			}
			c.curChunkSig = chunkSig
		}
		if chunkSize == 0 {
			if c.streamCtx != nil {
				want := computeChunkSignature(c.streamCtx, c.prevSig, emptyPayloadSHA256)
				if !hmac.Equal([]byte(c.curChunkSig), []byte(want)) {
					return c.fail(ErrSignatureMismatch)
				}
				c.prevSig = c.curChunkSig
				c.curChunkSig = ""
			}
			terminated := false
			for i := 0; i < maxChunkTrailerLines; i++ {
				tline, terr := readLineBounded(c.br, maxChunkHeaderLineBytes)
				if terr != nil {
					if errors.Is(terr, io.EOF) {
						return c.fail(io.ErrUnexpectedEOF)
					}
					return c.fail(fmt.Errorf("read aws-chunked trailer: %w", terr))
				}
				if strings.TrimRight(tline, "\r\n") == "" {
					terminated = true
					break
				}
			}
			if !terminated {
				return c.fail(fmt.Errorf("aws-chunked trailer exceeds limit (%d lines)", maxChunkTrailerLines))
			}
			if c.maxDecoded >= 0 && c.decoded != c.maxDecoded {
				return c.fail(fmt.Errorf("aws-chunked decoded length mismatch: got %d, expected %d", c.decoded, c.maxDecoded))
			}
			c.eof = true
			return 0, io.EOF
		}
		c.remaining = chunkSize
		if c.streamCtx != nil {
			c.curChunkHash = sha256.New()
		}
	}

	toRead := int64(len(p))
	if toRead > c.remaining {
		toRead = c.remaining
	}
	n, err := c.br.Read(p[:toRead])
	if n > 0 && c.curChunkHash != nil {
		_, _ = c.curChunkHash.Write(p[:n])
	}
	c.remaining -= int64(n)
	c.decoded += int64(n)
	if c.maxDecoded >= 0 && c.decoded > c.maxDecoded {
		c.verifyErr = fmt.Errorf("aws-chunked payload exceeds x-amz-decoded-content-length (%d)", c.maxDecoded)
		return n, c.verifyErr
	}
	if errors.Is(err, io.EOF) {
		c.verifyErr = io.ErrUnexpectedEOF
		return n, io.ErrUnexpectedEOF
	}
	if c.remaining == 0 && err == nil {
		b1, rerr1 := c.br.ReadByte()
		if rerr1 != nil {
			if errors.Is(rerr1, io.EOF) {
				c.verifyErr = io.ErrUnexpectedEOF
				return n, io.ErrUnexpectedEOF
			}
			c.verifyErr = fmt.Errorf("read aws-chunked delimiter: %w", rerr1)
			return n, c.verifyErr
		}
		b2, rerr2 := c.br.ReadByte()
		if rerr2 != nil {
			if errors.Is(rerr2, io.EOF) {
				c.verifyErr = io.ErrUnexpectedEOF
				return n, io.ErrUnexpectedEOF
			}
			c.verifyErr = fmt.Errorf("read aws-chunked delimiter: %w", rerr2)
			return n, c.verifyErr
		}
		if b1 != '\r' || b2 != '\n' {
			c.verifyErr = fmt.Errorf("malformed aws-chunked delimiter")
			return n, c.verifyErr
		}
		if c.streamCtx != nil && c.curChunkHash != nil {
			chunkSum := hex.EncodeToString(c.curChunkHash.Sum(nil))
			want := computeChunkSignature(c.streamCtx, c.prevSig, chunkSum)
			if !hmac.Equal([]byte(c.curChunkSig), []byte(want)) {
				c.verifyErr = ErrSignatureMismatch
				return n, ErrSignatureMismatch
			}
			c.prevSig = c.curChunkSig
			c.curChunkSig = ""
			c.curChunkHash = nil
		}
	}
	return n, err
}
