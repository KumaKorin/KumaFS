package ratelimit

import (
	"crypto/tls"
	"net/http/httptest"
	"testing"
	"time"
)

func TestTokenBucketLimiterAndCleanup(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	l := NewLimiter(60, 2) // 1 req/sec, burst 2
	l.now = func() time.Time { return now }
	l.lastCleanup = now

	if ok, _ := l.AllowWait("1.2.3.4"); !ok {
		t.Fatal("first request should be allowed")
	}
	if ok, _ := l.AllowWait("1.2.3.4"); !ok {
		t.Fatal("second burst request should be allowed")
	}
	ok, wait := l.AllowWait("1.2.3.4")
	if ok || wait < time.Second {
		t.Fatalf("third request should be limited with wait>=1s, got ok=%v wait=%v", ok, wait)
	}

	// Refill after 1s
	now = now.Add(time.Second)
	if ok, _ := l.AllowWait("1.2.3.4"); !ok {
		t.Fatal("request after 1s refill should be allowed")
	}

	// Advance past idle TTL to verify stale bucket cleanup
	now = now.Add(defaultBucketIdleTTL + time.Minute)
	if ok, _ := l.AllowWait("5.6.7.8"); !ok {
		t.Fatal("new key should be allowed")
	}
	if _, exists := l.buckets["1.2.3.4"]; exists {
		t.Fatal("expected stale bucket for 1.2.3.4 to be evicted")
	}
}

func TestFailureLimiterSlidingWindow(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	fl := NewFailureLimiter(3, time.Minute)
	fl.now = func() time.Time { return now }
	fl.lastCleanup = now

	if blocked, _ := fl.IsBlocked("ip1"); blocked {
		t.Fatal("fresh key must not be blocked")
	}
	fl.RecordFailure("ip1")
	now = now.Add(10 * time.Second)
	fl.RecordFailure("ip1")
	if blocked, _ := fl.IsBlocked("ip1"); blocked {
		t.Fatal("2 failures must not block when max=3")
	}
	now = now.Add(10 * time.Second)
	fl.RecordFailure("ip1")
	blocked, retry := fl.IsBlocked("ip1")
	if !blocked || retry <= 0 {
		t.Fatalf("3 failures must block with retry>0, got blocked=%v retry=%v", blocked, retry)
	}

	// Different IP stays unaffected
	if blocked, _ := fl.IsBlocked("ip2"); blocked {
		t.Fatal("unrelated ip2 must not be blocked")
	}

	// Advance so oldest failure expires (at t=0, expired at t=61s)
	now = now.Add(41 * time.Second)
	if blocked, _ := fl.IsBlocked("ip1"); blocked {
		t.Fatal("oldest failure expired, should no longer be blocked")
	}

	// Reset clears failures
	fl.RecordFailure("ip1")
	fl.Reset("ip1")
	if _, exists := fl.entries["ip1"]; exists {
		t.Fatal("expected ip1 entry cleared on Reset")
	}
}

func TestClientIPAndIsHTTPS(t *testing.T) {
	trusted, err := ParseTrustedProxies([]string{"127.0.0.1/8", "10.0.0.0/8", "::1/128", "198.51.100.5"})
	if err != nil {
		t.Fatal(err)
	}

	// Untrusted peer cannot spoof XFF, CF-Connecting-IP, or X-Forwarded-Proto
	untrustedReq := httptest.NewRequest("GET", "/", nil)
	untrustedReq.RemoteAddr = "203.0.113.9:4321"
	untrustedReq.Header.Set("CF-Connecting-IP", "8.8.8.8")
	untrustedReq.Header.Set("X-Forwarded-For", "1.1.1.1")
	untrustedReq.Header.Set("X-Forwarded-Proto", "https")
	if got := ClientIP(untrustedReq, trusted); got != "203.0.113.9" {
		t.Fatalf("untrusted peer spoofed ClientIP: got %q", got)
	}
	if IsHTTPS(untrustedReq, trusted) {
		t.Fatal("untrusted peer must not spoof HTTPS")
	}

	// Trusted peer ignores spoofed CF-Connecting-IP and honors X-Forwarded-For instead
	cfReq := httptest.NewRequest("GET", "/", nil)
	cfReq.RemoteAddr = "127.0.0.1:5000"
	cfReq.Header.Set("CF-Connecting-IP", "8.8.8.8")
	cfReq.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.42")
	cfReq.Header.Set("X-Forwarded-Proto", "http, https")
	if got := ClientIP(cfReq, trusted); got != "203.0.113.42" {
		t.Fatalf("expected X-Forwarded-For 203.0.113.42 (ignoring spoofed CF-Connecting-IP), got %q", got)
	}
	if !IsHTTPS(cfReq, trusted) {
		t.Fatal("expected trusted rightmost X-Forwarded-Proto=https to be true")
	}

	// Rightmost X-Forwarded-Proto=http defeats spoofed leftmost https
	spoofProtoReq := httptest.NewRequest("GET", "/", nil)
	spoofProtoReq.RemoteAddr = "127.0.0.1:5000"
	spoofProtoReq.Header.Add("X-Forwarded-Proto", "https")
	spoofProtoReq.Header.Add("X-Forwarded-Proto", "http")
	if IsHTTPS(spoofProtoReq, trusted) {
		t.Fatal("spoofed leftmost X-Forwarded-Proto=https must not beat rightmost http")
	}

	// Multiple X-Forwarded-For header lines are combined safely
	multiXFFReq := httptest.NewRequest("GET", "/", nil)
	multiXFFReq.RemoteAddr = "127.0.0.1:5000"
	multiXFFReq.Header.Add("X-Forwarded-For", "9.9.9.9")
	multiXFFReq.Header.Add("X-Forwarded-For", "203.0.113.88")
	if got := ClientIP(multiXFFReq, trusted); got != "203.0.113.88" {
		t.Fatalf("expected rightmost XFF header value 203.0.113.88, got %q", got)
	}

	// All-trusted XFF returns peer IP instead of spoofable leftmost entry
	allTrustedReq := httptest.NewRequest("GET", "/", nil)
	allTrustedReq.RemoteAddr = "10.0.0.2:8080"
	allTrustedReq.Header.Set("X-Forwarded-For", "127.0.0.99, 10.0.0.1")
	if got := ClientIP(allTrustedReq, trusted); got != "10.0.0.2" {
		t.Fatalf("expected peer IP 10.0.0.2 when all XFF hops are trusted, got %q", got)
	}

	// IPv4-mapped IPv6 canonicalizes to IPv4, IPv6 aggregates to /64
	if got := PeerIP("[::ffff:203.0.113.5]:443"); got != "203.0.113.5" {
		t.Fatalf("expected canonical IPv4 203.0.113.5, got %q", got)
	}
	if got := RateLimitKey("2001:db8:abcd:1234::1"); got != "2001:db8:abcd:1234::/64" {
		t.Fatalf("expected IPv6 /64 key, got %q", got)
	}

	// Trusted peer walks XFF rightmost non-trusted to defeat spoofed leftmost entry
	xffReq := httptest.NewRequest("GET", "/", nil)
	xffReq.RemoteAddr = "10.0.0.2:8080"
	xffReq.Header.Set("X-Forwarded-For", "9.9.9.9, 203.0.113.77, 10.0.0.1")
	if got := ClientIP(xffReq, trusted); got != "203.0.113.77" {
		t.Fatalf("expected rightmost non-trusted IP 203.0.113.77, got %q", got)
	}

	// Direct TLS is always HTTPS regardless of proxy trust
	tlsReq := httptest.NewRequest("GET", "/", nil)
	tlsReq.RemoteAddr = "203.0.113.9:4321"
	tlsReq.TLS = &tls.ConnectionState{}
	if !IsHTTPS(tlsReq, nil) {
		t.Fatal("direct TLS request must be HTTPS")
	}

	// Invalid CIDR rejected
	if _, err := ParseTrustedProxies([]string{"not-a-cidr"}); err == nil {
		t.Fatal("expected error for invalid trusted proxy entry")
	}
}
