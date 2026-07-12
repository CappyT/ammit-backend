// Package heur is a faithful Go port of scoreFeatures() from the Ammit
// extension (extension/src/heuristics.js). It MUST stay in lockstep with the
// JS: the golden fixtures in heur_test.go are generated from the JS source —
// regenerate them whenever the extension scorer changes, and bump
// FeaturesVersion together with the extension's FEATURES_VERSION.
package heur

import "fmt"

const (
	DefaultAIThreshold = 5
	FeaturesVersion    = 2 // v2: + livePerformances (yt), concerts/merch (sp)
)

// Features mirrors the extension's extracted feature snapshot. Pointers keep
// the null/undefined semantics of the JS (absent ≠ zero).
type Features struct {
	AIKeyword        bool     `json:"aiKeyword"`
	MBPresent        *bool    `json:"mbPresent"`
	Subscribers      *float64 `json:"subscribers"`
	MonthlyListeners *float64 `json:"monthlyListeners"`
	TotalReleases    float64  `json:"totalReleases"`
	DatedReleases    float64  `json:"datedReleases"`
	Share2024Plus    *float64 `json:"share2024plus"`
	ReleasesPerMonth *float64 `json:"releasesPerMonth"`
	HasDescription   bool     `json:"hasDescription"`
	Concerts         *float64 `json:"concerts"`
	Merch            *float64 `json:"merch"`
	LivePerformances *bool    `json:"livePerformances"`
}

type Result struct {
	Score   int      `json:"score"`
	Verdict string   `json:"verdict"` // ai | unsure | human
	Reasons []string `json:"reasons"`
}

func orZero(p *float64) float64 {
	if p == nil {
		return 0
	}
	return *p
}

// VerdictFor mirrors verdictFor(score, aiThreshold): the unsure band sits two
// points below the configurable ai cutoff.
func VerdictFor(score, aiThreshold int) string {
	if aiThreshold == 0 {
		aiThreshold = DefaultAIThreshold
	}
	switch {
	case score >= aiThreshold:
		return "ai"
	case score >= aiThreshold-2:
		return "unsure"
	default:
		return "human"
	}
}

// Score mirrors scoreFeatures(f, aiThreshold) including the calibrated guards
// and the real-world-footprint veto. Keep the rule ORDER identical to the JS
// so the reasons list matches too.
func Score(f Features, aiThreshold int) Result {
	var score int
	var reasons []string
	add := func(pts int, why string) {
		score += pts
		reasons = append(reasons, fmt.Sprintf("+%d %s", pts, why))
	}

	sampled := f.DatedReleases
	popular := orZero(f.MonthlyListeners) >= 50000
	bigFanbase := orZero(f.Subscribers) >= 300000

	if f.AIKeyword {
		add(4, "suno/udio/AI keyword in name or description")
	}
	if f.MBPresent != nil && !*f.MBPresent {
		add(3, "absent from MusicBrainz")
	}
	if !bigFanbase && sampled >= 3 && f.Share2024Plus != nil && *f.Share2024Plus >= 0.8 && f.TotalReleases >= 5 {
		add(4, fmt.Sprintf("catalog ~all 2024+ (%d releases)", int(f.TotalReleases)))
	}
	if f.TotalReleases == 0 && f.MBPresent != nil && !*f.MBPresent && orZero(f.Subscribers) < 10000 && !popular {
		add(2, "no releases, unknown ghost channel")
	}
	if f.TotalReleases >= 20 && orZero(f.Subscribers) < 20000 && !popular {
		add(2, fmt.Sprintf("%d releases but small audience", int(f.TotalReleases)))
	}
	if sampled >= 3 && f.ReleasesPerMonth != nil && *f.ReleasesPerMonth >= 1.5 {
		add(2, fmt.Sprintf("inhuman cadence (%.1f releases/month)", *f.ReleasesPerMonth))
	}
	if !f.HasDescription {
		add(1, "no channel description")
	}

	footprint := orZero(f.Concerts) > 0 || orZero(f.Merch) > 0 ||
		(f.LivePerformances != nil && *f.LivePerformances)
	verdict := VerdictFor(score, aiThreshold)
	if footprint {
		reasons = append(reasons, "veto: real-world footprint (concerts/merch/live)")
		verdict = "human"
	}
	return Result{Score: score, Verdict: verdict, Reasons: reasons}
}

// Evidence is the client-submitted snapshot attached to a report.
type Evidence struct {
	FV       int       `json:"fv"`
	Features *Features `json:"features"`
}

// Gate replicates the server-side evidence gate: it returns "" when the
// evidence plausibly describes AI slop, else the sticky needs-review reason.
// This is the anti-brigading core: real-artist evidence can never auto-promote.
func Gate(e *Evidence) string {
	if e == nil || e.Features == nil {
		return "no-evidence"
	}
	if e.FV != FeaturesVersion {
		return "stale-evidence"
	}
	f := e.Features
	if f.MBPresent != nil && *f.MBPresent {
		return "mb-present"
	}
	if orZero(f.Subscribers) >= 300000 || orZero(f.MonthlyListeners) >= 300000 {
		return "big-audience"
	}
	if r := Score(*f, DefaultAIThreshold); r.Verdict != "ai" {
		return "scored-" + r.Verdict
	}
	return ""
}
