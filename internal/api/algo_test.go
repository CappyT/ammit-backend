// Extensive tests over the self-tuning algorithms and the trust-boundary
// helpers (client IP behind Cloudflare, buckets, limiters, PoW, EWMA).
package api

import (
	"crypto/sha256"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CappyT/ammit-backend/internal/config"
	"github.com/CappyT/ammit-backend/internal/publish"
)

// --- client IP derivation (service always sits behind Cloudflare) ---

func req(remote string, hdr map[string]string) *http.Request {
	r := httptest.NewRequest("POST", "/v1/reports", nil)
	r.RemoteAddr = remote
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	return r
}

func TestClientIP(t *testing.T) {
	chain := []string{"Cf-Connecting-Ip", "X-Real-Ip", "X-Forwarded-For"}
	cases := []struct {
		name       string
		hdr        map[string]string
		remote     string
		want       string
		fromHeader bool
	}{
		{"cf header", map[string]string{"Cf-Connecting-Ip": "203.0.113.7"}, "10.0.0.2:1", "203.0.113.7", true},
		{"cf wins over xff", map[string]string{"Cf-Connecting-Ip": "203.0.113.7", "X-Forwarded-For": "198.51.100.1"}, "10.0.0.2:1", "203.0.113.7", true},
		{"x-real-ip fallback", map[string]string{"X-Real-Ip": "198.51.100.9"}, "10.0.0.2:1", "198.51.100.9", true},
		{"xff first hop", map[string]string{"X-Forwarded-For": "198.51.100.1, 172.16.0.1, 10.0.0.1"}, "10.0.0.2:1", "198.51.100.1", true},
		{"xff single", map[string]string{"X-Forwarded-For": "198.51.100.2"}, "10.0.0.2:1", "198.51.100.2", true},
		{"xff with spaces", map[string]string{"X-Forwarded-For": "  198.51.100.3  , 10.0.0.1"}, "10.0.0.2:1", "198.51.100.3", true},
		{"ipv6 compressed", map[string]string{"Cf-Connecting-Ip": "2001:db8::1"}, "10.0.0.2:1", "2001:db8::1", true},
		{"ipv6 full", map[string]string{"Cf-Connecting-Ip": "2001:0db8:0000:0042:0000:0000:0000:0001"}, "10.0.0.2:1", "2001:db8:0:42::1", true},
		{"ipv4 with port", map[string]string{"Cf-Connecting-Ip": "203.0.113.7:4433"}, "10.0.0.2:1", "203.0.113.7", true},
		{"ipv6 bracket port", map[string]string{"Cf-Connecting-Ip": "[2001:db8::2]:443"}, "10.0.0.2:1", "2001:db8::2", true},
		{"garbage header falls through", map[string]string{"Cf-Connecting-Ip": "not-an-ip", "X-Real-Ip": "198.51.100.4"}, "10.0.0.2:1", "198.51.100.4", true},
		{"no headers → remoteaddr", nil, "192.0.2.9:5555", "192.0.2.9", false},
		{"all garbage → remoteaddr", map[string]string{"Cf-Connecting-Ip": "??", "X-Forwarded-For": "unknown"}, "192.0.2.9:5555", "192.0.2.9", false},
		{"4in6 unmapped", map[string]string{"Cf-Connecting-Ip": "::ffff:203.0.113.7"}, "10.0.0.2:1", "203.0.113.7", true},
	}
	for _, c := range cases {
		a, from := clientIP(req(c.remote, c.hdr), chain)
		if a.String() != c.want || from != c.fromHeader {
			t.Errorf("%s: got %s (fromHeader=%v), want %s (%v)", c.name, a, from, c.want, c.fromHeader)
		}
	}
}

func FuzzParseAddr(f *testing.F) {
	for _, s := range []string{"1.2.3.4", "1.2.3.4:80", "[::1]:443", "2001:db8::1", "", "unknown", "999.1.1.1", "::ffff:1.2.3.4", "a,b,c"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		parseAddr(s) // must never panic
	})
}

// --- bucket prefixes and rotation ---

func TestBucketPrefix(t *testing.T) {
	mk := netip.MustParseAddr
	if bucketPrefix(mk("203.0.113.7")) != bucketPrefix(mk("203.0.113.250")) {
		t.Fatal("same /24 must share a bucket")
	}
	if bucketPrefix(mk("203.0.113.7")) == bucketPrefix(mk("203.0.114.7")) {
		t.Fatal("different /24 must differ")
	}
	if bucketPrefix(mk("2001:db8:1:1::1")) != bucketPrefix(mk("2001:db8:1:2::1")) {
		t.Fatal("same /48 must share a bucket")
	}
	if bucketPrefix(mk("2001:db8:1::1")) == bucketPrefix(mk("2001:db9:1::1")) {
		t.Fatal("different /48 must differ")
	}
	if bucketPrefix(netip.Addr{}) != "invalid" {
		t.Fatal("invalid address must land in the shared invalid bucket")
	}
}

func TestBucketKeyRotationAndSalt(t *testing.T) {
	if bucketKey("203.0.113.0/24", "salt", 100) == bucketKey("203.0.113.0/24", "salt", 101) {
		t.Fatal("weekly rotation must change the key")
	}
	if bucketKey("203.0.113.0/24", "salt-a", 100) == bucketKey("203.0.113.0/24", "salt-b", 100) {
		t.Fatal("different salts must change the key")
	}
	if len(bucketKey("x", "s", 1)) != 24 {
		t.Fatal("key length must stay 24")
	}
}

// --- token buckets with an injected clock ---

func TestTokenBucketRefill(t *testing.T) {
	tb := newTokenBuckets(10, 5, 100) // 10/min, burst 5
	now := time.Unix(1_000_000, 0)
	tb.now = func() time.Time { return now }

	for i := 0; i < 5; i++ {
		if !tb.allow("k") {
			t.Fatalf("burst request %d denied", i)
		}
	}
	if tb.allow("k") {
		t.Fatal("burst exhausted but allowed")
	}
	now = now.Add(30 * time.Second) // 10/min → 5 tokens back
	for i := 0; i < 5; i++ {
		if !tb.allow("k") {
			t.Fatalf("post-refill request %d denied", i)
		}
	}
	if tb.allow("k") {
		t.Fatal("refill overshoot")
	}
	// Refill never exceeds burst.
	now = now.Add(time.Hour)
	granted := 0
	for tb.allow("k") {
		granted++
	}
	if granted != 5 {
		t.Fatalf("burst cap broken: %d tokens after long idle", granted)
	}
}

func TestTokenBucketKeyIsolationAndEviction(t *testing.T) {
	tb := newTokenBuckets(1, 1, 50)
	now := time.Unix(2_000_000, 0)
	tb.now = func() time.Time { return now }

	if !tb.allow("a") || tb.allow("a") {
		t.Fatal("key a: want exactly 1 from burst")
	}
	if !tb.allow("b") {
		t.Fatal("key b must be independent")
	}
	// Flood with distinct keys: map stays bounded.
	for i := 0; i < 500; i++ {
		tb.allow("flood-" + strconv.Itoa(i))
	}
	if len(tb.m) > 50 {
		t.Fatalf("bucket map grew to %d (cap 50)", len(tb.m))
	}
}

// --- EWMA controller dynamics ---

func TestAdaptiveEWMADecay(t *testing.T) {
	a := newAdaptive(16)
	a.minute = 1000
	// Simulate a 10k-rpm burst for 3 minutes.
	for m := int64(1001); m <= 1003; m++ {
		a.count = 10000
		a.roll(m)
	}
	burstRPM := a.rpm
	if burstRPM < 5000 {
		t.Fatalf("EWMA after burst too low: %.0f", burstRPM)
	}
	if bits := a.bitsFor(burstRPM); bits <= 16 || bits > 24 {
		t.Fatalf("difficulty must rise under flood, got %d", bits)
	}
	// 30 quiet minutes: decay pulls the estimate (and difficulty) back down.
	a.roll(1003 + 30)
	if a.rpm > 5 {
		t.Fatalf("EWMA did not decay: %.2f", a.rpm)
	}
	if bits := a.bitsFor(a.rpm); bits != 16 {
		t.Fatalf("difficulty must return to floor, got %d", bits)
	}
}

func TestAdaptiveBoundsProperty(t *testing.T) {
	a := newAdaptive(16)
	rng := rand.New(rand.NewSource(42))
	for i := 0; i < 10_000; i++ {
		r := rng.Float64() * 1e12
		bits := a.bitsFor(r)
		if bits < 16 || bits > 24 {
			t.Fatalf("bits out of [16,24] at rpm=%.0f: %d", r, bits)
		}
		s := a.samplingFor(r)
		if s < 0.05 || s > 1 {
			t.Fatalf("sampling out of [0.05,1] at rpm=%.0f: %f", r, s)
		}
		grace := max(a.baseBits, bits-2)
		if grace < 16 || grace > bits {
			t.Fatalf("grace out of range at rpm=%.0f: %d (bits %d)", r, grace, bits)
		}
	}
	// Monotonicity: more load never lowers difficulty or raises sampling.
	prevBits, prevS := 0, 2.0
	for r := 1.0; r < 1e9; r *= 1.7 {
		b, s := a.bitsFor(r), a.samplingFor(r)
		if b < prevBits {
			t.Fatalf("bits not monotonic at rpm=%.0f", r)
		}
		if s > prevS+1e-9 {
			t.Fatalf("sampling not monotonic at rpm=%.0f", r)
		}
		prevBits, prevS = b, s
	}
}

func TestQuorumsMonotonicProperty(t *testing.T) {
	prev := 0
	for active := 0; active <= 2_000_000; active += 9973 {
		q, b := publish.Quorums(active, 0, 0)
		if q < prev {
			t.Fatalf("quorum not monotonic at active=%d", active)
		}
		if q < 3 || q > 50 || b < 3 || b > q {
			t.Fatalf("quorum bounds broken at active=%d: %d/%d", active, q, b)
		}
		prev = q
	}
}

// --- spike guard: window reset + fixed mode ---

func TestSpikeGuardWindowReset(t *testing.T) {
	s := newSpikeGuard(5)
	hour := int64(100)
	s.nowHour = func() int64 { return hour }

	fired := 0
	for i := 0; i < 8; i++ {
		if s.hit("x") {
			fired++
		}
	}
	if fired != 1 {
		t.Fatalf("fixed mode: fired %d, want 1", fired)
	}
	hour++ // new window: counters and flags reset, it can fire again
	fired = 0
	for i := 0; i < 8; i++ {
		if s.hit("x") {
			fired++
		}
	}
	if fired != 1 {
		t.Fatalf("after window reset: fired %d, want 1", fired)
	}
}

// --- PoW verification table + adaptive grace ---

func powServer(t *testing.T, baseBits int) *Server {
	t.Helper()
	cfg := baseCfg()
	cfg.PowBits = baseBits
	return New(cfg, nil, &publish.Artifact{})
}

func TestPowVerificationTable(t *testing.T) {
	s := powServer(t, 8)
	install, artist := uuid(1), ytID('Z')
	valid := mintPow(install, artist, 8)

	cases := []struct {
		name   string
		header string
		want   bool
	}{
		{"valid", valid, true},
		{"empty", "", false},
		{"no colon", "12345", false},
		{"non-numeric ts", "abc:1", false},
		{"expired", fmt.Sprintf("%d:0", time.Now().Unix()-9999), false},
		{"future skew", fmt.Sprintf("%d:0", time.Now().Unix()+120), false},
		{"wrong nonce", strconv.FormatInt(time.Now().Unix(), 10) + ":definitely-wrong", false},
	}
	for _, c := range cases {
		if got := s.powOK(install, artist, c.header); got != c.want {
			t.Errorf("%s: powOK=%v, want %v", c.name, got, c.want)
		}
	}
	// Binding: a proof minted for one install/artist must not transfer. A
	// single foreign payload can collide by chance (2^-bits for the ts the
	// proof was minted in — a real CI flake), so probe several: broken
	// binding validates every one, chance validates ~1/256 of them.
	installHits, artistHits := 0, 0
	for i := 0; i < 4; i++ {
		if s.powOK(uuid(2+i), artist, valid) {
			installHits++
		}
		if s.powOK(install, ytID(byte('A'+i)), valid) {
			artistHits++
		}
	}
	if installHits == 4 {
		t.Error("proof must be bound to installId")
	}
	if artistHits == 4 {
		t.Error("proof must be bound to artistId")
	}
}

func TestPowAdaptiveGrace(t *testing.T) {
	s := powServer(t, 8)
	// Force high load: effective difficulty rises, but verification only
	// requires bits-2 so clients on a cached config keep passing.
	s.ad.mu.Lock()
	s.ad.rpm = 60 * 16 // 16× target → +4 bits
	s.ad.minute = time.Now().Unix()/60 + 1
	s.ad.mu.Unlock()
	if got := s.ad.powBits(); got != 12 {
		t.Fatalf("expected effective bits 12, got %d", got)
	}
	if got := s.ad.powGrace(); got != 10 {
		t.Fatalf("expected grace 10, got %d", got)
	}
	install, artist := uuid(3), ytID('W')
	if !s.powOK(install, artist, mintPow(install, artist, 10)) {
		t.Fatal("proof at grace difficulty must pass")
	}
	weak := mintPow(install, artist, 8) // old floor difficulty
	// A specifically 8-bit-but-not-10-bit proof should fail; mintPow may get
	// lucky, so only assert when the proof is genuinely below grace.
	if lz := powLeadingZeros(install, artist, weak); lz < 10 {
		if s.powOK(install, artist, weak) {
			t.Fatal("proof below grace difficulty must fail")
		}
	}
}

func powLeadingZeros(install, artist, header string) int {
	i := strings.IndexByte(header, ':')
	sum := sha256.Sum256([]byte(install + "|" + artist + "|" + header[:i] + "|" + header[i+1:]))
	return leadingZeros(sum[:])
}

// --- aggregation boundaries (ratio and age) ---

func TestContestRatioBoundary(t *testing.T) {
	// 2 not_ai on 4 reports+2 = 2/6 = 0.333… < 0.34 → NOT contested.
	ts, _ := newTestServer(t, nil)
	e := ytID('E')
	for i := 1; i <= 4; i++ {
		report(t, ts, e, i, fmt.Sprintf("10.10.%d.1", i), aiEvidence)
	}
	for i := 7; i <= 8; i++ {
		notAI(t, ts, e, i, fmt.Sprintf("10.11.%d.1", i))
	}
	adminPost(t, ts, "/admin/aggregate", `{}`)
	if !hasChannel(artifact(t, ts), e) {
		t.Fatal("ratio just below threshold must still promote")
	}
}

func TestAgeGate(t *testing.T) {
	ts, st := newTestServer(t, func(c *config.Config) { c.MinAgeHours = 48 })
	f := ytID('F')
	for i := 1; i <= 3; i++ {
		report(t, ts, f, i, fmt.Sprintf("10.12.%d.1", i), aiEvidence)
	}
	adminPost(t, ts, "/admin/aggregate", `{}`)
	if hasChannel(artifact(t, ts), f) {
		t.Fatal("fresh artist must wait out the age gate")
	}
	// Backdate first_seen beyond the gate → next aggregation promotes.
	if _, err := st.Exec(`UPDATE artists SET first_seen = ? WHERE artist_key = ?`,
		time.Now().UnixMilli()-49*3600_000, "yt:"+f); err != nil {
		t.Fatal(err)
	}
	adminPost(t, ts, "/admin/aggregate", `{}`)
	if !hasChannel(artifact(t, ts), f) {
		t.Fatal("aged artist must promote")
	}
}

// --- ip fallback metric ---

func TestIPFallbackMetric(t *testing.T) {
	ts, _ := newTestServer(t, nil)
	// baseCfg trusts only Cf-Connecting-Ip; a request without it falls back to
	// RemoteAddr (the ip bucket runs before body parsing, so an empty body is
	// enough to exercise it).
	res, err := http.Post(ts.URL+"/v1/reports", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if metric(t, ts, "ammit_ip_fallback_total") < 1 {
		t.Fatal("fallback to RemoteAddr must be counted")
	}
}
