package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/bits"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CappyT/ammit-backend/internal/config"
	"github.com/CappyT/ammit-backend/internal/publish"
	"github.com/CappyT/ammit-backend/internal/store"
)

func baseCfg() config.Config {
	return config.Config{
		AdminToken: "testtoken", HMACSalt: "test", IPHeaders: []string{"Cf-Connecting-Ip"},
		MinInstalls: 3, MinIPBuckets: 3, MinAgeHours: 0, NotAIRatio: 0.34,
		CapInstallDay: 8, CapIPDay: 100,
		RateIPPerMin: 6000, RateIPBurst: 6000, GlobalRPS: 1000,
		PowBits: 8, PowTTLSec: 300, SpikePerHour: 0, Sampling: 1.0,
	}
}

func testSeed() *publish.Artifact {
	name := "Seed Artist"
	id := "UCseedseedseedseedseed00"
	return &publish.Artifact{
		Artists: []publish.Artist{{Name: &name, ChannelID: &id, Confidence: "confirmed", Source: "seed"}},
		Stats:   map[string]any{},
	}
}

// newTestServer builds a fresh server on sqlite (or TEST_PG_DSN when set and
// pg=true is requested via AMMIT_TEST_DRIVER=postgres).
func newTestServer(t *testing.T, mut func(*config.Config)) (*httptest.Server, *store.Store) {
	t.Helper()
	driver, dsn := "sqlite", filepath.Join(t.TempDir(), "test.db")
	if os.Getenv("AMMIT_TEST_DRIVER") == "postgres" {
		driver, dsn = "postgres", os.Getenv("TEST_PG_DSN")
		if dsn == "" {
			t.Skip("TEST_PG_DSN not set")
		}
	}
	st, err := store.Open(driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if driver == "postgres" { // isolate runs on a shared database
		for _, tbl := range []string{"reports", "artists", "kv"} {
			if _, err := st.DB.Exec("TRUNCATE " + tbl); err != nil {
				t.Fatal(err)
			}
		}
	}
	cfg := baseCfg()
	if mut != nil {
		mut(&cfg)
	}
	ts := httptest.NewServer(New(cfg, st, testSeed()).Handler())
	t.Cleanup(ts.Close)
	return ts, st
}

const aiEvidence = `{"fv":2,"features":{"mbPresent":false,"datedReleases":5,"share2024plus":1,"totalReleases":12,"subscribers":100,"hasDescription":false,"releasesPerMonth":2}}`
const realEvidence = `{"fv":2,"features":{"mbPresent":true,"datedReleases":5,"share2024plus":1,"totalReleases":12,"subscribers":100,"hasDescription":false,"releasesPerMonth":2}}`

func uuid(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }
func ytID(c byte) string {
	return "UC" + strings.Repeat(string(c), 22)
}

func post(t *testing.T, ts *httptest.Server, path, body, ip string, hdr map[string]string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("POST", ts.URL+path, bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cf-Connecting-Ip", ip)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res
}

// report submits a valid report with a freshly minted PoW header (PoW is
// mandatory in production; tests run at 8 bits ≈ 256 hashes).
func report(t *testing.T, ts *httptest.Server, artist string, install int, ip, evidence string) *http.Response {
	body := fmt.Sprintf(`{"platform":"yt","artistId":%q,"name":"A","action":"report","evidence":%s,"installId":%q,"extVersion":"t"}`,
		artist, evidence, uuid(install))
	return post(t, ts, "/v1/reports", body, ip, map[string]string{"X-Ammit-Pow": mintPow(uuid(install), artist, 8)})
}

func notAI(t *testing.T, ts *httptest.Server, artist string, install int, ip string) *http.Response {
	body := fmt.Sprintf(`{"platform":"yt","artistId":%q,"action":"not_ai","installId":%q}`, artist, uuid(install))
	return post(t, ts, "/v1/reports", body, ip, map[string]string{"X-Ammit-Pow": mintPow(uuid(install), artist, 8)})
}

func adminPost(t *testing.T, ts *httptest.Server, path, body string) *http.Response {
	return post(t, ts, path, body, "10.9.9.9", map[string]string{"Authorization": "Bearer testtoken"})
}

func artifact(t *testing.T, ts *httptest.Server) publish.Artifact {
	t.Helper()
	res, err := http.Get(ts.URL + "/v1/blocklist.json")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var a publish.Artifact
	if err := json.NewDecoder(res.Body).Decode(&a); err != nil {
		t.Fatal(err)
	}
	return a
}

func hasChannel(a publish.Artifact, id string) bool {
	for _, x := range a.Artists {
		if x.ChannelID != nil && *x.ChannelID == id {
			return true
		}
	}
	return false
}

func metric(t *testing.T, ts *httptest.Server, name string) int {
	t.Helper()
	res, err := http.Get(ts.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var buf bytes.Buffer
	buf.ReadFrom(res.Body)
	for _, line := range strings.Split(buf.String(), "\n") {
		if strings.HasPrefix(line, name+" ") {
			n, _ := strconv.Atoi(strings.Fields(line)[1])
			return n
		}
	}
	return -1
}

func TestValidation(t *testing.T) {
	ts, _ := newTestServer(t, nil)
	bad := []string{
		`{"platform":"xx","artistId":"` + ytID('A') + `","action":"report","installId":"` + uuid(1) + `"}`,
		`{"platform":"yt","artistId":"UCshort","action":"report","installId":"` + uuid(1) + `"}`,
		`{"platform":"yt","artistId":"` + ytID('A') + `","action":"nope","installId":"` + uuid(1) + `"}`,
		`{"platform":"yt","artistId":"` + ytID('A') + `","action":"report","installId":"nope"}`,
		`not json`,
	}
	for i, b := range bad {
		if res := post(t, ts, "/v1/reports", b, "10.0.0.1", nil); res.StatusCode != 400 {
			t.Errorf("case %d: got %d, want 400", i, res.StatusCode)
		}
	}
}

func TestPromotionFlow(t *testing.T) {
	ts, _ := newTestServer(t, nil)
	a := ytID('A')

	if res := report(t, ts, a, 1, "10.0.1.1", aiEvidence); res.StatusCode != 202 {
		t.Fatalf("report: %d", res.StatusCode)
	}
	report(t, ts, a, 1, "10.0.1.1", aiEvidence) // duplicate, idempotent
	report(t, ts, a, 2, "10.0.2.1", aiEvidence)
	adminPost(t, ts, "/admin/aggregate", `{}`)
	if hasChannel(artifact(t, ts), a) {
		t.Fatal("promoted with 2 installs")
	}

	report(t, ts, a, 3, "10.0.3.1", aiEvidence)
	adminPost(t, ts, "/admin/aggregate", `{}`)
	art := artifact(t, ts)
	if !hasChannel(art, a) {
		t.Fatal("not promoted with 3 installs / 3 subnets")
	}
	if art.Stats["crowd"].(float64) < 1 || !hasChannel(art, "UCseedseedseedseedseed00") {
		t.Fatal("artifact must contain seed + crowd")
	}

	// same subnet: 3 installs, 1 bucket → no promotion
	b := ytID('B')
	for n := 4; n <= 6; n++ {
		report(t, ts, b, n, "10.7.7.7", aiEvidence)
	}
	adminPost(t, ts, "/admin/aggregate", `{}`)
	if hasChannel(artifact(t, ts), b) {
		t.Fatal("promoted from a single subnet")
	}
}

func TestEvidenceGateAndDecide(t *testing.T) {
	ts, _ := newTestServer(t, nil)
	c := ytID('C')
	for n := 1; n <= 3; n++ {
		report(t, ts, c, n, fmt.Sprintf("10.1.%d.1", n), realEvidence)
	}
	adminPost(t, ts, "/admin/aggregate", `{}`)
	if hasChannel(artifact(t, ts), c) {
		t.Fatal("mb-present evidence must never auto-promote")
	}

	req, _ := http.NewRequest("GET", ts.URL+"/admin/queue", nil)
	req.Header.Set("Authorization", "Bearer testtoken")
	res, _ := http.DefaultClient.Do(req)
	var queue []map[string]any
	json.NewDecoder(res.Body).Decode(&queue)
	res.Body.Close()
	found := false
	for _, q := range queue {
		if q["artistKey"] == "yt:"+c && q["needsReview"] == "mb-present" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected mb-present flag in admin queue")
	}

	if res := adminPost(t, ts, "/admin/decide", fmt.Sprintf(`{"artistKey":"yt:%s","status":"confirmed"}`, c)); res.StatusCode != 200 {
		t.Fatalf("decide: %d", res.StatusCode)
	}
	art := artifact(t, ts)
	for _, x := range art.Artists {
		if x.ChannelID != nil && *x.ChannelID == c && x.Confidence != "confirmed" {
			t.Fatal("decide must publish as confirmed")
		}
	}
	if !hasChannel(art, c) {
		t.Fatal("confirmed artist missing from artifact")
	}
}

func TestContestAndNotAiTightening(t *testing.T) {
	ts, st := newTestServer(t, nil)
	d := ytID('D')

	// not_ai for an artist with no report activity is dropped silently
	notAI(t, ts, d, 9, "10.3.9.1")
	var n int
	st.QueryRow(`SELECT COUNT(*) FROM reports WHERE artist_key = ?`, "yt:"+d).Scan(&n)
	if n != 0 {
		t.Fatal("not_ai without activity must not be stored")
	}

	for i := 1; i <= 3; i++ {
		report(t, ts, d, i, fmt.Sprintf("10.2.%d.1", i), aiEvidence)
	}
	for i := 7; i <= 8; i++ {
		notAI(t, ts, d, i, fmt.Sprintf("10.3.%d.1", i))
	}
	adminPost(t, ts, "/admin/aggregate", `{}`)
	if hasChannel(artifact(t, ts), d) {
		t.Fatal("contested artist (2/5 not_ai) must not promote")
	}
}

func TestAdminAuth(t *testing.T) {
	ts, _ := newTestServer(t, nil)
	if res := post(t, ts, "/admin/aggregate", `{}`, "10.0.0.1", nil); res.StatusCode != 401 {
		t.Fatalf("unauthenticated admin: %d, want 401", res.StatusCode)
	}
}

func TestInstallDailyCap(t *testing.T) {
	ts, st := newTestServer(t, nil) // cap 8
	for i := 0; i < 10; i++ {
		report(t, ts, ytID(byte('E'+i)), 1, "10.5.0.1", aiEvidence)
	}
	var n int
	st.QueryRow(`SELECT COUNT(*) FROM reports WHERE install_id = ?`, uuid(1)).Scan(&n)
	if n != 8 {
		t.Fatalf("stored %d, want cap 8", n)
	}
	if metric(t, ts, "ammit_dropped_cap_total") < 2 {
		t.Fatal("cap drops not counted")
	}
}

func TestPerIPRateLimit(t *testing.T) {
	ts, st := newTestServer(t, func(c *config.Config) { c.RateIPPerMin = 1; c.RateIPBurst = 2 })
	for i := 1; i <= 5; i++ {
		res := report(t, ts, ytID('R'), i, "10.6.0.1", aiEvidence)
		if res.StatusCode != 202 {
			t.Fatalf("rate-limited requests must still 202, got %d", res.StatusCode)
		}
	}
	var n int
	st.QueryRow(`SELECT COUNT(*) FROM reports`).Scan(&n)
	if n > 2 {
		t.Fatalf("stored %d, want ≤ burst 2", n)
	}
	if metric(t, ts, "ammit_dropped_rate_total") < 3 {
		t.Fatal("rate drops not counted")
	}
}

func TestGlobalShed(t *testing.T) {
	ts, st := newTestServer(t, func(c *config.Config) { c.GlobalRPS = 0 }) // ceiling ~0 → shed everything past burst
	for i := 1; i <= 5; i++ {
		if res := report(t, ts, ytID('S'), i, fmt.Sprintf("10.8.%d.1", i), aiEvidence); res.StatusCode != 202 {
			t.Fatalf("shed must 202, got %d", res.StatusCode)
		}
	}
	var n int
	st.QueryRow(`SELECT COUNT(*) FROM reports`).Scan(&n)
	if n != 0 {
		t.Fatalf("stored %d during shed, want 0", n)
	}
	if metric(t, ts, "ammit_dropped_shed_total") < 5 {
		t.Fatal("shed drops not counted")
	}
}

func leadingZeros(b []byte) int {
	n := 0
	for _, x := range b {
		if x == 0 {
			n += 8
			continue
		}
		n += bits.LeadingZeros8(x)
		break
	}
	return n
}

func mintPow(installID, artistID string, powBits int) string {
	ts := fmt.Sprint(time.Now().Unix())
	for n := 0; ; n++ {
		nonce := strconv.Itoa(n)
		sum := sha256.Sum256([]byte(installID + "|" + artistID + "|" + ts + "|" + nonce))
		if leadingZeros(sum[:]) >= powBits {
			return ts + ":" + nonce
		}
	}
}

func TestPoW(t *testing.T) {
	ts, st := newTestServer(t, func(c *config.Config) { c.PowBits = 8 })
	a := ytID('P')

	// no header → silently dropped (PoW is mandatory)
	raw := fmt.Sprintf(`{"platform":"yt","artistId":%q,"action":"report","evidence":%s,"installId":%q}`, a, aiEvidence, uuid(1))
	post(t, ts, "/v1/reports", raw, "10.4.1.1", nil)
	// stale timestamp → dropped
	staleTs := fmt.Sprint(time.Now().Unix() - 9999)
	post(t, ts, "/v1/reports", raw, "10.4.1.1", map[string]string{"X-Ammit-Pow": staleTs + ":42"})
	var n int
	st.QueryRow(`SELECT COUNT(*) FROM reports`).Scan(&n)
	if n != 0 {
		t.Fatal("report without valid PoW must be dropped")
	}
	if metric(t, ts, "ammit_pow_fail_total") < 1 {
		t.Fatal("pow failures not counted")
	}

	// valid minted header → stored
	body := fmt.Sprintf(`{"platform":"yt","artistId":%q,"action":"report","evidence":%s,"installId":%q}`, a, aiEvidence, uuid(2))
	post(t, ts, "/v1/reports", body, "10.4.2.1", map[string]string{"X-Ammit-Pow": mintPow(uuid(2), a, 8)})
	st.QueryRow(`SELECT COUNT(*) FROM reports`).Scan(&n)
	if n != 1 {
		t.Fatalf("valid PoW not stored (rows=%d)", n)
	}
}

func TestSpikeTripwire(t *testing.T) {
	ts, st := newTestServer(t, func(c *config.Config) { c.SpikePerHour = 3 })
	a := ytID('T')
	for i := 1; i <= 4; i++ {
		report(t, ts, a, i, fmt.Sprintf("10.9.%d.1", i), aiEvidence)
	}
	var review string
	st.QueryRow(`SELECT COALESCE(needs_review, '') FROM artists WHERE artist_key = ?`, "yt:"+a).Scan(&review)
	if review != "spike" {
		t.Fatalf("needs_review=%q, want spike", review)
	}
	if metric(t, ts, "ammit_spike_frozen_total") != 1 {
		t.Fatal("spike freeze not counted")
	}
}

func TestETagAndConfig(t *testing.T) {
	ts, _ := newTestServer(t, func(c *config.Config) { c.PowBits = 12; c.Sampling = 0.5 })
	r1, _ := http.Get(ts.URL + "/v1/blocklist.json")
	r1.Body.Close()
	etag := r1.Header.Get("ETag")
	if etag == "" || !strings.Contains(r1.Header.Get("Cache-Control"), "max-age=3600") {
		t.Fatal("missing etag/cache-control")
	}
	req, _ := http.NewRequest("GET", ts.URL+"/v1/blocklist.json", nil)
	req.Header.Set("If-None-Match", etag)
	r2, _ := http.DefaultClient.Do(req)
	r2.Body.Close()
	if r2.StatusCode != 304 {
		t.Fatalf("conditional GET: %d, want 304", r2.StatusCode)
	}

	rc, err := http.Get(ts.URL + "/v1/config")
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Body.Close()
	var cfg struct {
		Pow      struct{ Bits int }
		Sampling float64
	}
	json.NewDecoder(rc.Body).Decode(&cfg)
	if cfg.Pow.Bits != 12 || cfg.Sampling != 0.5 {
		t.Fatalf("config mismatch: %+v", cfg)
	}
}
