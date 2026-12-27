package sigv4

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"kumafs/internal/vfs"
)

func signHeaderReq(r *http.Request, ak, sk, region string, now time.Time, payloadHash string) {
	amzDate := now.UTC().Format(TimeFormatISO8601)
	dateStamp := now.UTC().Format("20060102")
	r.Header.Set("X-Amz-Date", amzDate)
	r.Header.Set("X-Amz-Content-Sha256", payloadHash)
	signedHeaders := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	canon := buildCanonicalRequest(r, r.URL.Query(), signedHeaders, payloadHash)
	sig := computeSignature(sk, dateStamp, region, "s3", amzDate, canon)
	r.Header.Set("Authorization", fmt.Sprintf(
		"%s Credential=%s/%s/%s/s3/aws4_request, SignedHeaders=%s, Signature=%s",
		Algorithm, ak, dateStamp, region, strings.Join(signedHeaders, ";"), sig,
	))
}

func TestVerifierHeaderAndPresigned(t *testing.T) {
	now := time.Now().UTC()
	p := &vfs.Principal{ID: "p1", AccessKey: "AKTEST", SecretKey: "SKTESTSECRET", OwnerID: "u1"}
	v := &Verifier{
		LookupKey: func(_ context.Context, ak string) (*vfs.Principal, error) {
			if ak == p.AccessKey {
				return p, nil
			}
			return nil, ErrInvalidAccessKey
		},
	}

	// Valid header signature (virtual-hosted style)
	body := []byte("hello sigv4")
	sum := sha256.Sum256(body)
	sumHex := hex.EncodeToString(sum[:])
	req := httptest.NewRequest(http.MethodPut, "http://media.s3.localhost/a/b.txt", bytes.NewReader(body))
	req.Host = "media.s3.localhost"
	signHeaderReq(req, p.AccessKey, p.SecretKey, "us-east-1", now, sumHex)
	got, err := v.Verify(req)
	if err != nil || got.AccessKey != p.AccessKey {
		t.Fatalf("expected valid header sig, got %+v err=%v", got, err)
	}

	// Tampered signature
	badReq := httptest.NewRequest(http.MethodPut, "http://media.s3.localhost/a/b.txt", bytes.NewReader(body))
	badReq.Host = "media.s3.localhost"
	signHeaderReq(badReq, p.AccessKey, "WRONGSK", "us-east-1", now, sumHex)
	if _, err := v.Verify(badReq); !errors.Is(err, ErrSignatureMismatch) {
		t.Fatalf("expected ErrSignatureMismatch, got %v", err)
	}

	// Expired request (> MaxClockSkew)
	expReq := httptest.NewRequest(http.MethodGet, "http://media.s3.localhost/a/b.txt", nil)
	expReq.Host = "media.s3.localhost"
	signHeaderReq(expReq, p.AccessKey, p.SecretKey, "us-east-1", now.Add(-(MaxClockSkew + time.Minute)), UnsignedPayload)
	if _, err := v.Verify(expReq); !errors.Is(err, ErrRequestExpired) {
		t.Fatalf("expected ErrRequestExpired, got %v", err)
	}

	// Unknown access key
	unkReq := httptest.NewRequest(http.MethodGet, "http://media.s3.localhost/a/b.txt", nil)
	unkReq.Host = "media.s3.localhost"
	signHeaderReq(unkReq, "NOPE", p.SecretKey, "us-east-1", now, UnsignedPayload)
	if _, err := v.Verify(unkReq); !errors.Is(err, ErrInvalidAccessKey) {
		t.Fatalf("expected ErrInvalidAccessKey, got %v", err)
	}

	// Valid presigned URL
	amzDate := now.Format(TimeFormatISO8601)
	dateStamp := now.Format("20060102")
	q := url.Values{
		"X-Amz-Algorithm":     {Algorithm},
		"X-Amz-Credential":    {fmt.Sprintf("%s/%s/us-east-1/s3/aws4_request", p.AccessKey, dateStamp)},
		"X-Amz-Date":          {amzDate},
		"X-Amz-Expires":       {"300"},
		"X-Amz-SignedHeaders": {"host"},
	}
	preReq := httptest.NewRequest(http.MethodGet, "http://media.s3.localhost/a/b.txt?"+q.Encode(), nil)
	preReq.Host = "media.s3.localhost"
	canon := buildCanonicalRequest(preReq, q, []string{"host"}, UnsignedPayload)
	q.Set("X-Amz-Signature", computeSignature(p.SecretKey, dateStamp, "us-east-1", "s3", amzDate, canon))
	preReq.URL.RawQuery = q.Encode()
	if _, err := v.Verify(preReq); err != nil {
		t.Fatalf("expected valid presigned request, got %v", err)
	}

	// Presigned URL exceeding 7 days max rejected
	q.Set("X-Amz-Expires", strconv.Itoa(7*24*3600+1))
	preReq.URL.RawQuery = q.Encode()
	if _, err := v.Verify(preReq); !errors.Is(err, ErrMalformedAuth) {
		t.Fatalf("expected ErrMalformedAuth for expires > 7d, got %v", err)
	}
}

func TestWrapBodySHA256Verification(t *testing.T) {
	payload := []byte("verified-body-bytes")
	sum := sha256.Sum256(payload)
	sumHex := hex.EncodeToString(sum[:])

	// Matching hash passes
	okReq := httptest.NewRequest(http.MethodPut, "/b/k", bytes.NewReader(payload))
	okReq.Header.Set("X-Amz-Content-Sha256", sumHex)
	okReq.ContentLength = int64(len(payload))
	r := WrapBody(okReq)
	got, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("matching SHA-256 failed: got=%q err=%v", string(got), err)
	}
	if pv, ok := r.(PayloadVerifier); !ok || pv.Verify() != nil {
		t.Fatalf("expected PayloadVerifier.Verify() == nil")
	}

	// Mismatched hash fails with ErrContentSHA256Mismatch
	badReq := httptest.NewRequest(http.MethodPut, "/b/k", bytes.NewReader([]byte("tampered-body-bytes")))
	badReq.Header.Set("X-Amz-Content-Sha256", sumHex)
	badReq.ContentLength = int64(len(payload))
	rBad := WrapBody(badReq)
	if _, err := io.ReadAll(rBad); !errors.Is(err, ErrContentSHA256Mismatch) {
		t.Fatalf("expected ErrContentSHA256Mismatch, got %v", err)
	}

	// Empty body with non-empty hash fails on Verify() even without Read
	emptyBadReq := httptest.NewRequest(http.MethodPut, "/b/k", bytes.NewReader(nil))
	emptyBadReq.Header.Set("X-Amz-Content-Sha256", sumHex)
	emptyBadReq.ContentLength = 0
	rEmpty := WrapBody(emptyBadReq)
	if pv, ok := rEmpty.(PayloadVerifier); !ok || !errors.Is(pv.Verify(), ErrContentSHA256Mismatch) {
		t.Fatalf("expected ErrContentSHA256Mismatch for empty body with wrong hash")
	}

	// UNSIGNED-PAYLOAD bypasses hashing
	uReq := httptest.NewRequest(http.MethodPut, "/b/k", bytes.NewReader(payload))
	uReq.Header.Set("X-Amz-Content-Sha256", UnsignedPayload)
	if _, wrapped := WrapBody(uReq).(PayloadVerifier); wrapped {
		t.Fatal("UNSIGNED-PAYLOAD must not wrap with PayloadVerifier")
	}

	// AWS chunked decoding still works
	chunked := fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(payload), payload)
	cReq := httptest.NewRequest(http.MethodPut, "/b/k", strings.NewReader(chunked))
	cReq.Header.Set("X-Amz-Content-Sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD")
	decoded, err := io.ReadAll(WrapBody(cReq))
	if err != nil || !bytes.Equal(decoded, payload) {
		t.Fatalf("aws-chunked decode failed: got=%q err=%v", string(decoded), err)
	}

	// Malformed X-Amz-Content-Sha256 fails closed
	malReq := httptest.NewRequest(http.MethodPut, "/b/k", bytes.NewReader(payload))
	malReq.Header.Set("X-Amz-Content-Sha256", "not-a-valid-hash")
	if _, err := io.ReadAll(WrapBody(malReq)); !errors.Is(err, ErrContentSHA256Mismatch) {
		t.Fatalf("expected ErrContentSHA256Mismatch for malformed hash header, got %v", err)
	}

	// Adding unsigned Content-Encoding: aws-chunked must NOT bypass hex SHA-256 check
	bypassReq := httptest.NewRequest(http.MethodPut, "/b/k", bytes.NewReader([]byte("tampered-body-bytes")))
	bypassReq.Header.Set("Content-Encoding", "aws-chunked")
	bypassReq.Header.Set("X-Amz-Content-Sha256", sumHex)
	bypassReq.ContentLength = int64(len(payload))
	if _, err := io.ReadAll(WrapBody(bypassReq)); !errors.Is(err, ErrContentSHA256Mismatch) {
		t.Fatalf("expected unsigned aws-chunked header not to bypass SHA-256 check, got %v", err)
	}

	// Overlong aws-chunked header line is bounded (prevents OOM DoS)
	hugeLine := strings.Repeat("0", maxChunkHeaderLineBytes+64) + "\r\n"
	dosReq := httptest.NewRequest(http.MethodPut, "/b/k", strings.NewReader(hugeLine))
	dosReq.Header.Set("X-Amz-Content-Sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD")
	if _, err := io.ReadAll(WrapBody(dosReq)); err == nil {
		t.Fatal("expected bounded aws-chunked line error for overlong header")
	}

	// Spoofed X-Amz-Decoded-Content-Length is enforced inside awsChunkedReader
	spoofReq := httptest.NewRequest(http.MethodPut, "/b/k", strings.NewReader(chunked))
	spoofReq.Header.Set("X-Amz-Content-Sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD")
	spoofReq.Header.Set("X-Amz-Decoded-Content-Length", "4")
	if _, err := io.ReadAll(WrapBody(spoofReq)); err == nil {
		t.Fatal("expected error when aws-chunked decoded payload exceeds X-Amz-Decoded-Content-Length")
	}

	// Shorter decoded payload than X-Amz-Decoded-Content-Length fails
	shortLenReq := httptest.NewRequest(http.MethodPut, "/b/k", strings.NewReader(chunked))
	shortLenReq.Header.Set("X-Amz-Content-Sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD")
	shortLenReq.Header.Set("X-Amz-Decoded-Content-Length", strconv.Itoa(len(payload)+10))
	if _, err := io.ReadAll(WrapBody(shortLenReq)); err == nil {
		t.Fatal("expected error when aws-chunked decoded payload is shorter than X-Amz-Decoded-Content-Length")
	}

	// Premature EOF mid-chunk returns io.ErrUnexpectedEOF (never clean EOF)
	midTrunc := fmt.Sprintf("%x\r\n%s", len(payload), payload[:4])
	midReq := httptest.NewRequest(http.MethodPut, "/b/k", strings.NewReader(midTrunc))
	midReq.Header.Set("X-Amz-Content-Sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD")
	if _, err := io.ReadAll(WrapBody(midReq)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF on mid-chunk disconnect, got %v", err)
	}

	// Premature EOF between chunks (missing 0\r\n\r\n terminator) returns io.ErrUnexpectedEOF
	noTerm := fmt.Sprintf("%x\r\n%s\r\n", len(payload), payload)
	noTermReq := httptest.NewRequest(http.MethodPut, "/b/k", strings.NewReader(noTerm))
	noTermReq.Header.Set("X-Amz-Content-Sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD")
	if _, err := io.ReadAll(WrapBody(noTermReq)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF on missing terminator chunk, got %v", err)
	}

	// Malformed delimiter after chunk payload fails
	badDelim := fmt.Sprintf("%x\r\n%sXX0\r\n\r\n", len(payload), payload)
	badDelimReq := httptest.NewRequest(http.MethodPut, "/b/k", strings.NewReader(badDelim))
	badDelimReq.Header.Set("X-Amz-Content-Sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD")
	if _, err := io.ReadAll(WrapBody(badDelimReq)); err == nil {
		t.Fatal("expected error for malformed aws-chunked delimiter")
	}
}

func TestStreamingSigV4ChunkSignatures(t *testing.T) {
	now := time.Now().UTC()
	p := &vfs.Principal{ID: "p1", AccessKey: "AKSTREAM", SecretKey: "SKSTREAMSECRET", OwnerID: "u1"}
	v := &Verifier{
		LookupKey: func(_ context.Context, ak string) (*vfs.Principal, error) {
			if ak == p.AccessKey {
				return p, nil
			}
			return nil, ErrInvalidAccessKey
		},
	}

	chunk1 := []byte("hello ")
	chunk2 := []byte("streaming")
	totalLen := len(chunk1) + len(chunk2)

	buildStreamReq := func(tamperChunk bool, dropChunkSig bool) *http.Request {
		amzDate := now.Format(TimeFormatISO8601)
		dateStamp := now.Format("20060102")
		req := httptest.NewRequest(http.MethodPut, "http://media.s3.localhost/stream.bin", nil)
		req.Host = "media.s3.localhost"
		req.Header.Set("X-Amz-Date", amzDate)
		req.Header.Set("X-Amz-Content-Sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD")
		req.Header.Set("X-Amz-Decoded-Content-Length", strconv.Itoa(totalLen))
		signedHeaders := []string{"host", "x-amz-content-sha256", "x-amz-date", "x-amz-decoded-content-length"}
		canon := buildCanonicalRequest(req, req.URL.Query(), signedHeaders, "STREAMING-AWS4-HMAC-SHA256-PAYLOAD")
		scope := fmt.Sprintf("%s/us-east-1/s3/aws4_request", dateStamp)
		kSigning := deriveSigningKey(p.SecretKey, dateStamp, "us-east-1", "s3")
		seedSig := computeSignatureWithKey(kSigning, scope, amzDate, canon)
		req.Header.Set("Authorization", fmt.Sprintf(
			"%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
			Algorithm, p.AccessKey, scope, strings.Join(signedHeaders, ";"), seedSig,
		))

		sc := &StreamSignContext{SigningKey: kSigning, AmzDate: amzDate, Scope: scope, PrevSig: seedSig}
		sum1 := sha256.Sum256(chunk1)
		sig1 := computeChunkSignature(sc, seedSig, hex.EncodeToString(sum1[:]))
		sum2 := sha256.Sum256(chunk2)
		sig2 := computeChunkSignature(sc, sig1, hex.EncodeToString(sum2[:]))
		sigFinal := computeChunkSignature(sc, sig2, emptyPayloadSHA256)

		data1 := chunk1
		if tamperChunk {
			data1 = []byte("HELLO ")
		}
		var body bytes.Buffer
		if dropChunkSig {
			fmt.Fprintf(&body, "%x\r\n%s\r\n", len(data1), data1)
		} else {
			fmt.Fprintf(&body, "%x;chunk-signature=%s\r\n%s\r\n", len(data1), sig1, data1)
		}
		fmt.Fprintf(&body, "%x;chunk-signature=%s\r\n%s\r\n", len(chunk2), sig2, chunk2)
		fmt.Fprintf(&body, "0;chunk-signature=%s\r\n\r\n", sigFinal)
		req.Body = io.NopCloser(&body)
		return req
	}

	// Valid streaming payload
	_, rOK, err := v.VerifyRequest(buildStreamReq(false, false))
	if err != nil {
		t.Fatalf("VerifyRequest failed: %v", err)
	}
	wOK := WrapBody(rOK)
	got, err := io.ReadAll(wOK)
	if err != nil || string(got) != "hello streaming" {
		t.Fatalf("expected valid stream decode, got %q err=%v", string(got), err)
	}
	if pv, ok := wOK.(PayloadVerifier); !ok || pv.Verify() != nil {
		t.Fatalf("expected PayloadVerifier.Verify() == nil")
	}

	// Tampered chunk bytes rejected
	_, rTamper, err := v.VerifyRequest(buildStreamReq(true, false))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(WrapBody(rTamper)); !errors.Is(err, ErrSignatureMismatch) {
		t.Fatalf("expected ErrSignatureMismatch on tampered chunk, got %v", err)
	}

	// Missing chunk-signature rejected
	_, rDrop, err := v.VerifyRequest(buildStreamReq(false, true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(WrapBody(rDrop)); !errors.Is(err, ErrSignatureMismatch) {
		t.Fatalf("expected ErrSignatureMismatch on missing chunk-signature, got %v", err)
	}
}
