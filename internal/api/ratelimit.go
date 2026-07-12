package api

import (
	"sync"
	"time"
)

// tokenBuckets is a keyed token-bucket limiter (per ip-bucket) with a global
// size cap: under a flood of distinct keys it evicts the stalest entries
// instead of growing unbounded — memory safety beats per-key fairness there.
type tokenBuckets struct {
	mu      sync.Mutex
	m       map[string]*bucket
	rate    float64 // tokens per second
	burst   float64
	maxKeys int
	now     func() time.Time // injectable for deterministic tests
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newTokenBuckets(perMin, burst, maxKeys int) *tokenBuckets {
	return &tokenBuckets{
		m:       make(map[string]*bucket),
		rate:    float64(perMin) / 60.0,
		burst:   float64(burst),
		maxKeys: maxKeys,
		now:     time.Now,
	}
}

func (t *tokenBuckets) allow(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	b, ok := t.m[key]
	if !ok {
		if len(t.m) >= t.maxKeys {
			t.evictStale(now)
		}
		b = &bucket{tokens: t.burst, last: now}
		t.m[key] = b
	}
	b.tokens = min(t.burst, b.tokens+now.Sub(b.last).Seconds()*t.rate)
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	return false
}

// evictStale drops entries idle long enough to have fully refilled (they carry
// no state worth keeping). Called with the lock held.
func (t *tokenBuckets) evictStale(now time.Time) {
	idle := time.Duration(t.burst/t.rate) * time.Second
	for k, b := range t.m {
		if now.Sub(b.last) > idle {
			delete(t.m, k)
		}
	}
	// Still full of hot keys (true distributed flood): drop arbitrary entries;
	// affected keys restart with a full burst, which is acceptable under attack.
	for k := range t.m {
		if len(t.m) < t.maxKeys {
			break
		}
		delete(t.m, k)
	}
}

// spikeGuard counts reports per artist per rolling hour window; crossing the
// threshold freezes the artist (needs_review = 'spike') so coordinated
// campaigns become self-defeating signals. The threshold is RELATIVE to the
// hour's total traffic (one artist absorbing ≥5% of it, floor 10) so it needs
// no tuning at any scale; a fixed override (> 0) remains as emergency brake.
type spikeGuard struct {
	mu      sync.Mutex
	fixed   int   // > 0: absolute hourly threshold instead of the relative rule
	window  int64 // unix hour of the current window
	total   int
	counts  map[string]int
	flagged map[string]bool
	nowHour func() int64 // injectable for deterministic tests
}

func newSpikeGuard(fixed int) *spikeGuard {
	return &spikeGuard{
		fixed: fixed, counts: map[string]int{}, flagged: map[string]bool{},
		nowHour: func() int64 { return time.Now().Unix() / 3600 },
	}
}

// hit returns true exactly once per window when an artist crosses the threshold.
func (s *spikeGuard) hit(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	hour := s.nowHour()
	if hour != s.window {
		s.window = hour
		s.total = 0
		s.counts = map[string]int{}
		s.flagged = map[string]bool{}
	}
	s.total++
	s.counts[key]++
	if s.flagged[key] {
		return false
	}
	threshold := s.fixed
	if threshold <= 0 {
		threshold = max(10, (s.total+19)/20) // ceil(5% of hourly total), floor 10
	}
	if s.counts[key] >= threshold {
		s.flagged[key] = true
		return true
	}
	return false
}
