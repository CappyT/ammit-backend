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
	}
}

func (t *tokenBuckets) allow(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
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
// campaigns become self-defeating signals.
type spikeGuard struct {
	mu     sync.Mutex
	window int64 // unix hour of the current window
	counts map[string]int
	limit  int
}

func newSpikeGuard(limit int) *spikeGuard {
	return &spikeGuard{counts: make(map[string]int), limit: limit}
}

// hit returns true when this artist just crossed the hourly threshold.
func (s *spikeGuard) hit(key string) bool {
	if s.limit <= 0 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	hour := time.Now().Unix() / 3600
	if hour != s.window {
		s.window = hour
		s.counts = make(map[string]int)
	}
	s.counts[key]++
	return s.counts[key] == s.limit
}
