package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Client-IP resolution behind Cloudflare / reverse proxies.
//
// The service is designed to sit behind a tunnel: RemoteAddr is always the
// proxy pod, so the real client comes from headers. IP_HEADER is an ordered,
// comma-separated chain (default "Cf-Connecting-Ip,X-Real-Ip,X-Forwarded-For");
// the first header that parses wins. X-Forwarded-For uses its FIRST hop (the
// client). These headers are trustworthy precisely because the origin is not
// directly reachable — never expose the pod to the internet without the proxy.

// parseAddr accepts "1.2.3.4", "1.2.3.4:56", "2001:db8::1", "[::1]:80" and
// returns a normalized address (4-in-6 unmapped).
func parseAddr(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	a, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// clientIP walks the header chain, then falls back to RemoteAddr. The second
// return value reports whether a configured header resolved it (false =
// fallback, worth counting: behind a tunnel it means misconfiguration).
func clientIP(r *http.Request, headers []string) (netip.Addr, bool) {
	for _, h := range headers {
		v := r.Header.Get(h)
		if v == "" {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(h), "X-Forwarded-For") {
			v = strings.SplitN(v, ",", 2)[0]
		}
		if a, ok := parseAddr(v); ok {
			return a, true
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	a, _ := parseAddr(host)
	return a, false
}

// bucketPrefix collapses an address to its abuse-relevant network: /24 for
// IPv4, /48 for IPv6 (typical residential delegation). Invalid addresses
// share one bucket — they can only harm themselves.
func bucketPrefix(a netip.Addr) string {
	if !a.IsValid() {
		return "invalid"
	}
	bits := 24
	if a.Is6() {
		bits = 48
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return "invalid"
	}
	return p.String()
}

// bucketKey HMACs the prefix with a weekly-rotating salt: rate/distinctness
// signal without ever storing raw IPs, and buckets that expire on their own.
func bucketKey(prefix, salt string, week int64) string {
	mac := hmac.New(sha256.New, []byte(fmt.Sprintf("%s:%d", salt, week)))
	mac.Write([]byte(prefix))
	return hex.EncodeToString(mac.Sum(nil))[:24]
}
