package ratelimit

import (
	"fmt"
	"net"
	"net/http"
	"strings"
)

// DefaultTrustedProxies returns loopback-only CIDRs by default.
// Add reverse proxy / Docker bridge subnets explicitly when deploying behind a non-loopback proxy.
func DefaultTrustedProxies() []string {
	return []string{
		"127.0.0.1/8",
		"::1/128",
	}
}

// ParseTrustedProxies parses CIDR ranges or single IP addresses into net.IPNet entries.
func ParseTrustedProxies(entries []string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			_, network, err := net.ParseCIDR(s)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted proxy CIDR %q: %w", s, err)
			}
			out = append(out, network)
			continue
		}
		ip := net.ParseIP(s)
		if ip == nil {
			return nil, fmt.Errorf("invalid trusted proxy IP %q", s)
		}
		if v4 := ip.To4(); v4 != nil {
			out = append(out, &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)})
		} else {
			out = append(out, &net.IPNet{IP: ip.To16(), Mask: net.CIDRMask(128, 128)})
		}
	}
	return out, nil
}

// MustParseTrustedProxies parses trusted proxy entries, ignoring invalid ones.
func MustParseTrustedProxies(entries []string) []*net.IPNet {
	nets, err := ParseTrustedProxies(entries)
	if err == nil {
		return nets
	}
	var out []*net.IPNet
	for _, raw := range entries {
		parsed, perr := ParseTrustedProxies([]string{raw})
		if perr == nil {
			out = append(out, parsed...)
		}
	}
	return out
}

// IsTrustedIP reports whether ip falls inside any trusted proxy CIDR.
func IsTrustedIP(ip net.IP, trusted []*net.IPNet) bool {
	if ip == nil || len(trusted) == 0 {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	for _, n := range trusted {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// PeerIP extracts and canonicalizes the remote IP without port from net/http or net.Conn RemoteAddr strings.
func PeerIP(remoteAddr string) string {
	s := strings.TrimSpace(remoteAddr)
	if s == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = strings.Trim(host, "[]")
	} else {
		s = strings.Trim(s, "[]")
	}
	if ip := net.ParseIP(s); ip != nil {
		return canonicalIP(ip)
	}
	return s
}

// RateLimitKey aggregates IPv6 addresses to their /64 prefix to resist subnet rotation DoS,
// while leaving IPv4 addresses and non-IP identifiers canonicalized as-is.
func RateLimitKey(raw string) string {
	s := strings.TrimSpace(raw)
	ip := net.ParseIP(s)
	if ip == nil {
		return s
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	masked := ip.To16().Mask(net.CIDRMask(64, 128))
	return masked.String() + "/64"
}

// ClientIP resolves the real client IP, honoring X-Forwarded-For and X-Real-IP
// only when the immediate TCP peer is within trusted.
// CF-Connecting-IP is intentionally NOT prioritized blindly so non-Cloudflare reverse proxies
// (Nginx/Caddy) cannot have client-spoofed CF-Connecting-IP bypass rate limiters.
// For X-Forwarded-For, all header lines are combined and walked right-to-left to select the
// rightmost non-trusted valid IP; if all hops are trusted, the peer IP is returned.
func ClientIP(r *http.Request, trusted []*net.IPNet) string {
	if r == nil {
		return ""
	}
	peerStr := PeerIP(r.RemoteAddr)
	peer := net.ParseIP(peerStr)
	if peer == nil || !IsTrustedIP(peer, trusted) {
		return peerStr
	}

	if xffVals := r.Header.Values("X-Forwarded-For"); len(xffVals) > 0 {
		parts := strings.Split(strings.Join(xffVals, ","), ",")
		for i := len(parts) - 1; i >= 0; i-- {
			cand := strings.TrimSpace(parts[i])
			ip := net.ParseIP(cand)
			if ip == nil {
				continue
			}
			if !IsTrustedIP(ip, trusted) {
				return canonicalIP(ip)
			}
		}
		return peerStr
	}

	if xr := strings.TrimSpace(r.Header.Get("X-Real-IP")); xr != "" {
		if ip := net.ParseIP(xr); ip != nil {
			return canonicalIP(ip)
		}
	}

	return peerStr
}

// IsHTTPS reports whether the client connection is TLS directly or via a trusted proxy setting X-Forwarded-Proto: https.
// Uses the rightmost non-empty X-Forwarded-Proto entry across all header lines to resist spoofing.
func IsHTTPS(r *http.Request, trusted []*net.IPNet) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	peer := net.ParseIP(PeerIP(r.RemoteAddr))
	if peer == nil || !IsTrustedIP(peer, trusted) {
		return false
	}
	vals := r.Header.Values("X-Forwarded-Proto")
	if len(vals) == 0 {
		return false
	}
	parts := strings.Split(strings.Join(vals, ","), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		p := strings.TrimSpace(parts[i])
		if p != "" {
			return strings.EqualFold(p, "https")
		}
	}
	return false
}

func canonicalIP(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}
