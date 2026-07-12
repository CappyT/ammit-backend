// Package api wires the HTTP surface: report ingestion behind the anti-abuse
// ladder, the published artifact, server-driven client config, admin, and
// metrics. Design: docs/crowdsourcing-v2.md in the extension repo.
package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/bits"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/CappyT/ammit-backend/internal/config"
	"github.com/CappyT/ammit-backend/internal/heur"
	"github.com/CappyT/ammit-backend/internal/publish"
	"github.com/CappyT/ammit-backend/internal/store"
)

var (
	reYT      = regexp.MustCompile(`^UC[\w-]{22}$`)
	reSP      = regexp.MustCompile(`^[0-9A-Za-z]{22}$`)
	reInstall = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

type metrics struct {
	received, accepted            atomic.Int64
	droppedInvalid, droppedCap    atomic.Int64
	droppedRate, droppedShed      atomic.Int64
	droppedNotAI, powFail         atomic.Int64
	spikeFrozen, aggregateRuns    atomic.Int64
}

type Server struct {
	cfg     config.Config
	st      *store.Store
	seed    *publish.Artifact
	met     metrics
	perIP   *tokenBuckets
	global  *tokenBuckets
	spikes  *spikeGuard
	ad      *adaptive
}

func New(cfg config.Config, st *store.Store, seed *publish.Artifact) *Server {
	return &Server{
		cfg:    cfg,
		st:     st,
		seed:   seed,
		perIP:  newTokenBuckets(cfg.RateIPPerMin, cfg.RateIPBurst, 100_000),
		global: newTokenBuckets(cfg.GlobalRPS*60, cfg.GlobalRPS*2, 2),
		spikes: newSpikeGuard(cfg.SpikePerHour),
		ad:     newAdaptive(cfg.PowBits),
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/reports", s.handleReport)
	mux.HandleFunc("OPTIONS /v1/reports", s.handlePreflight)
	mux.HandleFunc("GET /v1/blocklist.json", s.handleBlocklist)
	mux.HandleFunc("GET /v1/config", s.handleConfig)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("GET /metrics", s.handleMetrics)
	mux.HandleFunc("GET /admin/queue", s.admin(s.handleQueue))
	mux.HandleFunc("POST /admin/decide", s.admin(s.handleDecide))
	mux.HandleFunc("POST /admin/aggregate", s.admin(s.handleAggregate))
	return mux
}

// --- helpers ---

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// accepted is the uniform "we heard you" reply — dropped or stored, the caller
// can't tell (no oracle for probing the filters).
func accepted(w http.ResponseWriter) { writeJSON(w, http.StatusAccepted, map[string]bool{"ok": true}) }

// ipBucket: /24 (or ipv6 /48) prefix, HMAC'd with a weekly-rotating key —
// distinctness + rate signal without ever storing a raw IP.
func (s *Server) ipBucket(r *http.Request) string {
	ip := strings.TrimSpace(r.Header.Get(s.cfg.IPHeader))
	if ip == "" {
		ip, _, _ = net.SplitHostPort(r.RemoteAddr)
	}
	var prefix string
	if strings.Contains(ip, ":") {
		parts := strings.Split(ip, ":")
		prefix = strings.Join(parts[:min(3, len(parts))], ":")
	} else {
		parts := strings.Split(ip, ".")
		prefix = strings.Join(parts[:min(3, len(parts))], ".")
	}
	week := time.Now().UnixMilli() / (7 * 86400_000)
	mac := hmac.New(sha256.New, []byte(fmt.Sprintf("%s:%d", s.cfg.HMACSalt, week)))
	mac.Write([]byte(prefix))
	return hex.EncodeToString(mac.Sum(nil))[:24]
}

// powOK verifies the stateless hashcash header "ts:nonce":
// sha256(installId|artistId|ts|nonce) must have >= powGrace() leading zero
// bits (the adaptive difficulty with a small lag allowance for clients on a
// cached /v1/config) and ts must be within the TTL window. One hash to
// verify, ~2^bits to mint. PoW is mandatory — there is no off switch.
func (s *Server) powOK(installID, artistID, header string) bool {
	parts := strings.SplitN(header, ":", 2)
	if len(parts) != 2 {
		return false
	}
	ts, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return false
	}
	if d := time.Now().Unix() - ts; d < -30 || d > int64(s.cfg.PowTTLSec) {
		return false
	}
	sum := sha256.Sum256([]byte(installID + "|" + artistID + "|" + parts[0] + "|" + parts[1]))
	zeros := 0
	for _, b := range sum {
		if b == 0 {
			zeros += 8
			continue
		}
		zeros += bits.LeadingZeros8(b)
		break
	}
	return zeros >= s.ad.powGrace()
}

// --- report ingestion ---

type reportIn struct {
	Platform   string         `json:"platform"`
	ArtistID   string         `json:"artistId"`
	Name       string         `json:"name"`
	Action     string         `json:"action"`
	Evidence   *heur.Evidence `json:"evidence"`
	InstallID  string         `json:"installId"`
	ExtVersion string         `json:"extVersion"`
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	s.met.received.Add(1)
	s.ad.hit() // load signal drives the adaptive PoW difficulty and sampling

	// Whole-service ceiling first: under a flood we answer 202 from memory and
	// never touch the parser or the DB. Shed, don't crash.
	if !s.global.allow("global") {
		s.met.droppedShed.Add(1)
		accepted(w)
		return
	}
	bucket := s.ipBucket(r)
	if !s.perIP.allow(bucket) {
		s.met.droppedRate.Add(1)
		accepted(w)
		return
	}

	var in reportIn
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		s.met.droppedInvalid.Add(1)
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "reason": "bad request"})
		return
	}
	okID := (in.Platform == "yt" && reYT.MatchString(in.ArtistID)) ||
		(in.Platform == "sp" && reSP.MatchString(in.ArtistID))
	if !okID || (in.Action != "report" && in.Action != "not_ai") || !reInstall.MatchString(in.InstallID) {
		s.met.droppedInvalid.Add(1)
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "reason": "bad request"})
		return
	}
	if !s.powOK(in.InstallID, in.ArtistID, r.Header.Get("X-Ammit-Pow")) {
		s.met.powFail.Add(1)
		accepted(w)
		return
	}

	dayAgo := time.Now().UnixMilli() - 86400_000
	var byInstall, byIP int
	_ = s.st.QueryRow(`SELECT COUNT(*) FROM reports WHERE install_id = ? AND created_at > ?`, in.InstallID, dayAgo).Scan(&byInstall)
	_ = s.st.QueryRow(`SELECT COUNT(*) FROM reports WHERE ip_bucket = ? AND created_at > ?`, bucket, dayAgo).Scan(&byIP)
	if byInstall >= s.cfg.CapInstallDay || byIP >= s.cfg.CapIPDay {
		s.met.droppedCap.Add(1)
		accepted(w)
		return
	}

	key := in.Platform + ":" + in.ArtistID

	// not_ai only counts against artists that already have report activity —
	// there is no global whitelist of humanity (see design doc).
	if in.Action == "not_ai" {
		var n int
		_ = s.st.QueryRow(`SELECT COUNT(*) FROM artists WHERE artist_key = ?`, key).Scan(&n)
		if n == 0 {
			s.met.droppedNotAI.Add(1)
			accepted(w)
			return
		}
	}

	var evidence any
	if in.Evidence != nil {
		b, _ := json.Marshal(in.Evidence)
		evidence = string(b)
	}
	res, err := s.st.Exec(`
		INSERT INTO reports (artist_key, name, action, install_id, ip_bucket, evidence, ext_version, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (artist_key, install_id, action) DO NOTHING`,
		key, in.Name, in.Action, in.InstallID, bucket, evidence, in.ExtVersion, time.Now().UnixMilli())
	if err != nil {
		accepted(w) // storage hiccup is not the client's business
		return
	}

	if n, _ := res.RowsAffected(); n > 0 && in.Action == "report" {
		_, _ = s.st.Exec(`INSERT INTO artists (artist_key, name, first_seen) VALUES (?, ?, ?) ON CONFLICT (artist_key) DO NOTHING`,
			key, in.Name, time.Now().UnixMilli())
		gate := heur.Gate(in.Evidence)
		var review string
		_ = s.st.QueryRow(`SELECT COALESCE(needs_review, '') FROM artists WHERE artist_key = ?`, key).Scan(&review)
		// Sticky-clearable: clean evidence clears a soft "no/stale evidence"
		// flag; hard flags (mb-present, big-audience, spike…) stick.
		if gate != "" && review == "" {
			_, _ = s.st.Exec(`UPDATE artists SET needs_review = ? WHERE artist_key = ?`, gate, key)
		}
		if gate == "" && (review == "no-evidence" || review == "stale-evidence") {
			_, _ = s.st.Exec(`UPDATE artists SET needs_review = NULL WHERE artist_key = ?`, key)
		}
		if s.spikes.hit(key) {
			_, _ = s.st.Exec(`UPDATE artists SET needs_review = 'spike' WHERE artist_key = ? AND needs_review IS NULL`, key)
			s.met.spikeFrozen.Add(1)
		}
	}
	s.met.accepted.Add(1)
	accepted(w)
}

func (s *Server) handlePreflight(w http.ResponseWriter, _ *http.Request) {
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
	h.Set("Access-Control-Allow-Headers", "content-type, x-ammit-pow")
	h.Set("Access-Control-Max-Age", "86400")
	w.WriteHeader(http.StatusNoContent)
}

// --- artifact + config ---

func (s *Server) handleBlocklist(w http.ResponseWriter, r *http.Request) {
	body, ok := s.st.KVGet("blocklist")
	if !ok {
		if _, err := publish.Publish(s.cfg, s.st, s.seed); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]bool{"ok": false})
			return
		}
		body, _ = s.st.KVGet("blocklist")
	}
	etag, _ := s.st.KVGet("etag")
	if r.Header.Get("If-None-Match") == etag {
		w.Header().Set("ETag", etag)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "public, max-age=3600")
	h.Set("ETag", etag)
	h.Set("Access-Control-Allow-Origin", "*")
	_, _ = w.Write([]byte(body))
}

// handleConfig serves the EFFECTIVE client-side dials, computed by the
// adaptive controller from observed load — abuse response is automatic, not
// an ops action. Cached at the edge for 5 minutes (the controller's grace
// band covers the lag). SAMPLING > 0 in the env pins sampling manually.
func (s *Server) handleConfig(w http.ResponseWriter, _ *http.Request) {
	sampling := s.ad.sampling()
	if s.cfg.Sampling > 0 {
		sampling = s.cfg.Sampling
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, map[string]any{
		"pow":           map[string]int{"bits": s.ad.powBits(), "ttlSec": s.cfg.PowTTLSec},
		"sampling":      sampling,
		"capInstallDay": s.cfg.CapInstallDay,
	})
}

// --- admin ---

func (s *Server) admin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		want := "Bearer " + s.cfg.AdminToken
		if s.cfg.AdminToken == "" ||
			subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(want)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]bool{"ok": false})
			return
		}
		next(w, r)
	}
}

func (s *Server) handleQueue(w http.ResponseWriter, _ *http.Request) {
	rows, err := s.st.Query(`
		SELECT a.artist_key, COALESCE(a.name, ''), a.status, COALESCE(a.needs_review, ''), COALESCE(a.first_seen, 0),
			(SELECT COUNT(DISTINCT install_id) FROM reports r WHERE r.artist_key = a.artist_key AND r.action = 'report'),
			(SELECT COUNT(DISTINCT install_id) FROM reports r WHERE r.artist_key = a.artist_key AND r.action = 'not_ai')
		FROM artists a WHERE a.status IN ('queued', 'community')
		ORDER BY 6 DESC LIMIT 200`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]bool{"ok": false})
		return
	}
	defer rows.Close()
	type row struct {
		ArtistKey   string `json:"artistKey"`
		Name        string `json:"name"`
		Status      string `json:"status"`
		NeedsReview string `json:"needsReview"`
		FirstSeen   int64  `json:"firstSeen"`
		Installs    int    `json:"installs"`
		NotAI       int    `json:"notAi"`
	}
	out := []row{}
	for rows.Next() {
		var x row
		if err := rows.Scan(&x.ArtistKey, &x.Name, &x.Status, &x.NeedsReview, &x.FirstSeen, &x.Installs, &x.NotAI); err == nil {
			out = append(out, x)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleDecide(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ArtistKey string `json:"artistKey"`
		Status    string `json:"status"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]bool{"ok": false})
		return
	}
	switch in.Status {
	case "confirmed", "rejected", "protected", "queued":
	default:
		writeJSON(w, http.StatusBadRequest, map[string]bool{"ok": false})
		return
	}
	res, err := s.st.Exec(`UPDATE artists SET status = ?, needs_review = NULL WHERE artist_key = ?`, in.Status, in.ArtistKey)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]bool{"ok": false})
		return
	}
	n, _ := res.RowsAffected()
	if _, err := publish.Publish(s.cfg, s.st, s.seed); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]bool{"ok": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "changed": n})
}

func (s *Server) handleAggregate(w http.ResponseWriter, _ *http.Request) {
	s.met.aggregateRuns.Add(1)
	sum, err := publish.Aggregate(s.cfg, s.st, s.seed)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, sum)
}

// Aggregate is the ticker entrypoint used by main.
func (s *Server) Aggregate() {
	s.met.aggregateRuns.Add(1)
	if _, err := publish.Aggregate(s.cfg, s.st, s.seed); err != nil {
		fmt.Println("[aggregate] error:", err)
	}
}

// --- metrics ---

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	c := func(name string, v int64) { fmt.Fprintf(w, "ammit_%s_total %d\n", name, v) }
	c("received", s.met.received.Load())
	c("accepted", s.met.accepted.Load())
	c("dropped_invalid", s.met.droppedInvalid.Load())
	c("dropped_cap", s.met.droppedCap.Load())
	c("dropped_rate", s.met.droppedRate.Load())
	c("dropped_shed", s.met.droppedShed.Load())
	c("dropped_notai", s.met.droppedNotAI.Load())
	c("pow_fail", s.met.powFail.Load())
	c("spike_frozen", s.met.spikeFrozen.Load())
	c("aggregate_runs", s.met.aggregateRuns.Load())
	rows, err := s.st.Query(`SELECT status, COUNT(*) FROM artists GROUP BY status`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var status string
			var n int
			if rows.Scan(&status, &n) == nil {
				fmt.Fprintf(w, "ammit_artists{status=%q} %d\n", status, n)
			}
		}
	}
	var reports int
	_ = s.st.QueryRow(`SELECT COUNT(*) FROM reports`).Scan(&reports)
	fmt.Fprintf(w, "ammit_reports_rows %d\n", reports)
	fmt.Fprintf(w, "ammit_pow_bits %d\n", s.ad.powBits())
	fmt.Fprintf(w, "ammit_sampling %.3f\n", s.ad.sampling())
	fmt.Fprintf(w, "ammit_load_rpm %.2f\n", s.ad.rate())
}
