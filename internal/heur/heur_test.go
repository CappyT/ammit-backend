package heur

import (
	"encoding/json"
	"testing"
)

// Golden fixtures generated from the extension's heuristics.js (2026-07-12,
// FEATURES_VERSION 2). Regenerate from the JS whenever the scorer changes:
//
//	node -e 'eval(fs.readFileSync("extension/src/heuristics.js","utf8")); …scoreFeatures(fixture)…'
const golden = `
[
 {"name":"ai-classic","features":{"aiKeyword":false,"mbPresent":false,"datedReleases":5,"share2024plus":1,"totalReleases":12,"subscribers":100,"hasDescription":false,"releasesPerMonth":2},"score":10,"verdict5":"ai","verdict3":"ai","verdict8":"ai"},
 {"name":"keyword","features":{"aiKeyword":true,"mbPresent":true,"datedReleases":2,"totalReleases":3,"subscribers":50,"hasDescription":true},"score":4,"verdict5":"unsure","verdict3":"ai","verdict8":"human"},
 {"name":"bigfanbase-veto-recency","features":{"mbPresent":true,"subscribers":515000,"datedReleases":10,"share2024plus":1,"totalReleases":10,"hasDescription":false},"score":1,"verdict5":"human","verdict3":"unsure","verdict8":"human"},
 {"name":"footprint-veto","features":{"mbPresent":false,"datedReleases":5,"share2024plus":1,"totalReleases":12,"subscribers":100,"hasDescription":false,"releasesPerMonth":2,"concerts":3},"score":10,"verdict5":"human","verdict3":"human","verdict8":"human"},
 {"name":"live-veto","features":{"mbPresent":false,"datedReleases":5,"share2024plus":1,"totalReleases":12,"subscribers":100,"hasDescription":false,"livePerformances":true},"score":8,"verdict5":"human","verdict3":"human","verdict8":"human"},
 {"name":"popular-suppress","features":{"mbPresent":false,"totalReleases":25,"subscribers":1000,"monthlyListeners":60000,"hasDescription":true,"datedReleases":2},"score":3,"verdict5":"unsure","verdict3":"ai","verdict8":"human"},
 {"name":"ghost","features":{"mbPresent":false,"totalReleases":0,"subscribers":500,"hasDescription":false},"score":6,"verdict5":"ai","verdict3":"ai","verdict8":"unsure"},
 {"name":"human-zero","features":{"mbPresent":true,"datedReleases":8,"share2024plus":0.2,"totalReleases":30,"subscribers":900000,"hasDescription":true,"releasesPerMonth":0.1},"score":0,"verdict5":"human","verdict3":"human","verdict8":"human"},
 {"name":"cadence-only","features":{"mbPresent":true,"datedReleases":4,"share2024plus":0.5,"totalReleases":20,"subscribers":50000,"hasDescription":true,"releasesPerMonth":1.8},"score":2,"verdict5":"human","verdict3":"unsure","verdict8":"human"},
 {"name":"threshold4","features":{"mbPresent":false,"datedReleases":2,"totalReleases":3,"subscribers":100,"hasDescription":false},"score":4,"verdict5":"unsure","verdict3":"ai","verdict8":"human"}
]`

type goldenCase struct {
	Name     string   `json:"name"`
	Features Features `json:"features"`
	Score    int      `json:"score"`
	Verdict5 string   `json:"verdict5"`
	Verdict3 string   `json:"verdict3"`
	Verdict8 string   `json:"verdict8"`
}

func TestGoldenParityWithJS(t *testing.T) {
	var cases []goldenCase
	if err := json.Unmarshal([]byte(golden), &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) != 10 {
		t.Fatalf("expected 10 fixtures, got %d", len(cases))
	}
	for _, c := range cases {
		for _, tc := range []struct {
			threshold int
			want      string
		}{{5, c.Verdict5}, {3, c.Verdict3}, {8, c.Verdict8}} {
			r := Score(c.Features, tc.threshold)
			if r.Score != c.Score {
				t.Errorf("%s@%d: score %d, want %d (%v)", c.Name, tc.threshold, r.Score, c.Score, r.Reasons)
			}
			if r.Verdict != tc.want {
				t.Errorf("%s@%d: verdict %s, want %s", c.Name, tc.threshold, r.Verdict, tc.want)
			}
		}
	}
}

func TestGate(t *testing.T) {
	tr := true
	fa := false
	big := 400000.0
	ai := Features{MBPresent: &fa, DatedReleases: 5, Share2024Plus: ptr(1.0), TotalReleases: 12, Subscribers: ptr(100.0), ReleasesPerMonth: ptr(2.0)}
	cases := []struct {
		name string
		e    *Evidence
		want string
	}{
		{"nil", nil, "no-evidence"},
		{"no-features", &Evidence{FV: FeaturesVersion}, "no-evidence"},
		{"stale-fv", &Evidence{FV: 1, Features: &ai}, "stale-evidence"},
		{"mb-present", &Evidence{FV: FeaturesVersion, Features: &Features{MBPresent: &tr}}, "mb-present"},
		{"big-audience", &Evidence{FV: FeaturesVersion, Features: &Features{MBPresent: &fa, Subscribers: &big}}, "big-audience"},
		{"scored-human", &Evidence{FV: FeaturesVersion, Features: &Features{HasDescription: true}}, "scored-human"},
		{"clean-ai", &Evidence{FV: FeaturesVersion, Features: &ai}, ""},
	}
	for _, c := range cases {
		if got := Gate(c.e); got != c.want {
			t.Errorf("%s: gate %q, want %q", c.name, got, c.want)
		}
	}
}

func ptr(f float64) *float64 { return &f }
