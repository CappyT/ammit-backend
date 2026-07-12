// Package publish owns aggregation (report thresholds → community tier) and
// artifact publishing (seed + crowd merged, ETag'd, optionally pushed to a git
// repo via the contents API — Gitea and GitHub share the shape).
package publish

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/CappyT/ammit-backend/internal/config"
	"github.com/CappyT/ammit-backend/internal/store"
)

type Artist struct {
	Name       *string `json:"name"`
	ChannelID  *string `json:"channelId"`
	SpotifyID  *string `json:"spotifyId"`
	Confidence string  `json:"confidence"`
	Source     string  `json:"source"`
}

type Artifact struct {
	Artists     []Artist       `json:"artists"`
	Stats       map[string]any `json:"stats"`
	GeneratedAt string         `json:"generatedAt"`
}

// LoadSeed reads the base blocklist from SEED_PATH or SEED_URL. An empty seed
// is allowed (crowd-only artifact) but logged loudly by the caller.
func LoadSeed(cfg config.Config) (*Artifact, error) {
	var raw []byte
	switch {
	case cfg.SeedPath != "":
		b, err := os.ReadFile(cfg.SeedPath)
		if err != nil {
			return nil, err
		}
		raw = b
	case cfg.SeedURL != "":
		res, err := http.Get(cfg.SeedURL)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return nil, fmt.Errorf("seed url: http %d", res.StatusCode)
		}
		var buf bytes.Buffer
		if _, err := buf.ReadFrom(http.MaxBytesReader(nil, res.Body, 32<<20)); err != nil {
			return nil, err
		}
		raw = buf.Bytes()
	default:
		return &Artifact{Artists: []Artist{}, Stats: map[string]any{}}, nil
	}
	var a Artifact
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, err
	}
	return &a, nil
}

type Summary struct {
	Promoted       int    `json:"promoted"`
	Demoted        int    `json:"demoted"`
	Crowd          int    `json:"crowd"`
	Total          int    `json:"total"`
	ETag           string `json:"etag"`
	ActiveInstalls int    `json:"activeInstalls"`
	QuorumInstalls int    `json:"quorumInstalls"`
	QuorumBuckets  int    `json:"quorumBuckets"`
}

// Quorums derives the promotion thresholds from the contributing population
// (distinct installs over the last 30 days): 3 while tiny, √-growth after,
// capped at 50 — no tuning as the userbase grows. Explicit env values (> 0)
// remain as the emergency brake.
func Quorums(activeInstalls, cfgInstalls, cfgBuckets int) (installs, buckets int) {
	installs = cfgInstalls
	if installs <= 0 {
		installs = int(math.Ceil(math.Sqrt(float64(activeInstalls)) / 4))
		installs = max(3, min(50, installs))
	}
	buckets = cfgBuckets
	if buckets <= 0 {
		buckets = max(3, (installs+1)/2)
	}
	return installs, buckets
}

// Aggregate applies the promotion/demotion rules, then republishes.
func Aggregate(cfg config.Config, st *store.Store, seed *Artifact) (Summary, error) {
	rows, err := st.Query(`
		SELECT a.artist_key, a.status, COALESCE(a.needs_review, ''), COALESCE(a.first_seen, 0),
			(SELECT COUNT(DISTINCT install_id) FROM reports r WHERE r.artist_key = a.artist_key AND r.action = 'report'),
			(SELECT COUNT(DISTINCT ip_bucket) FROM reports r WHERE r.artist_key = a.artist_key AND r.action = 'report'),
			(SELECT COUNT(DISTINCT install_id) FROM reports r WHERE r.artist_key = a.artist_key AND r.action = 'not_ai')
		FROM artists a WHERE a.status IN ('queued', 'community')`)
	if err != nil {
		return Summary{}, err
	}
	defer rows.Close()

	type cand struct {
		key, status, review        string
		firstSeen                  int64
		installs, buckets, notAI   int
	}
	var cands []cand
	for rows.Next() {
		var c cand
		if err := rows.Scan(&c.key, &c.status, &c.review, &c.firstSeen, &c.installs, &c.buckets, &c.notAI); err != nil {
			return Summary{}, err
		}
		cands = append(cands, c)
	}
	if err := rows.Err(); err != nil {
		return Summary{}, err
	}

	now := time.Now().UnixMilli()
	var sum Summary
	// Quorums scale with the active contributing population (30d window).
	if err := st.QueryRow(`SELECT COUNT(DISTINCT install_id) FROM reports WHERE created_at > ?`,
		now-30*86400_000).Scan(&sum.ActiveInstalls); err != nil {
		return Summary{}, err
	}
	sum.QuorumInstalls, sum.QuorumBuckets = Quorums(sum.ActiveInstalls, cfg.MinInstalls, cfg.MinIPBuckets)
	for _, c := range cands {
		contested := float64(c.notAI) >= float64(c.installs+c.notAI)*cfg.NotAIRatio && c.notAI > 0
		if c.status == "community" && contested {
			if _, err := st.Exec(`UPDATE artists SET status = 'queued', needs_review = 'contested' WHERE artist_key = ?`, c.key); err != nil {
				return Summary{}, err
			}
			sum.Demoted++
			continue
		}
		eligible := c.status == "queued" && c.review == "" && !contested &&
			c.installs >= sum.QuorumInstalls && c.buckets >= sum.QuorumBuckets &&
			now-c.firstSeen >= int64(cfg.MinAgeHours)*3600_000
		if eligible {
			if _, err := st.Exec(`UPDATE artists SET status = 'community', promoted_at = ? WHERE artist_key = ?`, now, c.key); err != nil {
				return Summary{}, err
			}
			sum.Promoted++
		}
	}

	p, err := Publish(cfg, st, seed)
	if err != nil {
		return Summary{}, err
	}
	sum.Crowd, sum.Total, sum.ETag = p.Crowd, p.Total, p.ETag
	return sum, nil
}

// Publish rebuilds the artifact (seed + promoted crowd, deduped by platform id),
// stores it in kv with its ETag, and pushes to git when the content changed.
func Publish(cfg config.Config, st *store.Store, seed *Artifact) (Summary, error) {
	have := map[string]bool{}
	for _, a := range seed.Artists {
		if a.ChannelID != nil {
			have["yt:"+*a.ChannelID] = true
		}
		if a.SpotifyID != nil {
			have["sp:"+*a.SpotifyID] = true
		}
	}

	rows, err := st.Query(`SELECT artist_key, name, status FROM artists WHERE status IN ('community', 'confirmed')`)
	if err != nil {
		return Summary{}, err
	}
	defer rows.Close()
	var crowd []Artist
	for rows.Next() {
		var key, status string
		var name *string
		if err := rows.Scan(&key, &name, &status); err != nil {
			return Summary{}, err
		}
		if have[key] || len(key) < 4 {
			continue
		}
		id := key[3:]
		a := Artist{Name: name, Confidence: status, Source: "crowd"}
		if key[:2] == "yt" {
			a.ChannelID = &id
		} else {
			a.SpotifyID = &id
		}
		crowd = append(crowd, a)
	}
	if err := rows.Err(); err != nil {
		return Summary{}, err
	}

	stats := map[string]any{}
	for k, v := range seed.Stats {
		stats[k] = v
	}
	stats["crowd"] = len(crowd)
	stats["total"] = len(seed.Artists) + len(crowd)

	body, err := json.Marshal(Artifact{
		Artists:     append(append([]Artist{}, seed.Artists...), crowd...),
		Stats:       stats,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return Summary{}, err
	}
	sum := sha256.Sum256(body)
	etag := `"` + hex.EncodeToString(sum[:16]) + `"`

	prev, _ := st.KVGet("etag")
	if err := st.KVSet("blocklist", string(body)); err != nil {
		return Summary{}, err
	}
	if err := st.KVSet("etag", etag); err != nil {
		return Summary{}, err
	}
	if etag != prev {
		go func() {
			if err := gitPush(cfg, body); err != nil {
				fmt.Fprintf(os.Stderr, "[git] publish failed: %v\n", err)
			}
		}()
	}
	return Summary{Crowd: len(crowd), Total: len(seed.Artists) + len(crowd), ETag: etag}, nil
}

// gitPush PUTs the artifact via the contents API (no-op unless configured).
func gitPush(cfg config.Config, content []byte) error {
	if cfg.GitAPIBase == "" || cfg.GitRepo == "" || cfg.GitToken == "" {
		return nil
	}
	base := fmt.Sprintf("%s/repos/%s/contents/%s", cfg.GitAPIBase, cfg.GitRepo, url.PathEscape(cfg.GitFilepath))
	client := &http.Client{Timeout: 30 * time.Second}

	req, _ := http.NewRequest("GET", base+"?ref="+url.QueryEscape(cfg.GitBranch), nil)
	req.Header.Set("Authorization", "token "+cfg.GitToken)
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	var sha string
	if res.StatusCode == 200 {
		var cur struct {
			SHA string `json:"sha"`
		}
		_ = json.NewDecoder(res.Body).Decode(&cur)
		sha = cur.SHA
	}
	res.Body.Close()

	payload := map[string]any{
		"message": "chore: publish community blocklist",
		"content": base64.StdEncoding.EncodeToString(content),
		"branch":  cfg.GitBranch,
	}
	if sha != "" {
		payload["sha"] = sha
	}
	body, _ := json.Marshal(payload)
	req, _ = http.NewRequest("PUT", base, bytes.NewReader(body))
	req.Header.Set("Authorization", "token "+cfg.GitToken)
	req.Header.Set("Content-Type", "application/json")
	res, err = client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		return fmt.Errorf("contents API %d", res.StatusCode)
	}
	return nil
}
