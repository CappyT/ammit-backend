package api

import (
	"math"
	"sync"
	"time"
)

// adaptive turns policy knobs into feedback loops driven by observed load.
// The philosophy: capacity limits are configuration (they describe the box),
// policy reacts on its own. One signal — an EWMA of received reports/minute —
// drives both the PoW difficulty and the client sampling rate served via
// /v1/config; promotion quorums scale with the active population (see
// quorums()); the spike tripwire scales with hourly traffic (see spikeGuard).
type adaptive struct {
	mu        sync.Mutex
	baseBits  int     // PoW floor (POW_BITS); auto only raises, never below
	targetRPM float64 // comfortable accepted volume per minute
	minute    int64
	count     int
	rpm       float64 // EWMA of per-minute received
}

func newAdaptive(baseBits int) *adaptive {
	return &adaptive{baseBits: baseBits, targetRPM: 60}
}

// hit records one received report.
func (a *adaptive) hit() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.roll(time.Now().Unix() / 60)
	a.count++
}

// roll folds a finished minute into the EWMA. Called with the lock held.
func (a *adaptive) roll(minute int64) {
	if minute == a.minute {
		return
	}
	// Decay covers idle gaps too: every elapsed minute without traffic pulls
	// the estimate down, so a burst's penalty fades on its own.
	for m := a.minute; m < minute && a.minute != 0; m++ {
		a.rpm = 0.7*a.rpm + 0.3*float64(a.count)
		a.count = 0
	}
	a.minute = minute
}

func (a *adaptive) rate() float64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.roll(time.Now().Unix() / 60)
	return a.rpm
}

// bitsFor: at or below target load the floor applies; above it, difficulty
// climbs with log2(rate/target) — a 100× flood costs every submitter ~2^7
// more work — capped at floor+8.
func (a *adaptive) bitsFor(r float64) int {
	if r <= a.targetRPM {
		return a.baseBits
	}
	extra := int(math.Ceil(math.Log2(r / a.targetRPM)))
	return min(a.baseBits+8, a.baseBits+extra)
}

// samplingFor shrinks fleet-wide report volume once load exceeds target.
func (a *adaptive) samplingFor(r float64) float64 {
	if r <= a.targetRPM {
		return 1
	}
	return math.Max(0.05, a.targetRPM/r)
}

func (a *adaptive) powBits() int      { return a.bitsFor(a.rate()) }
func (a *adaptive) sampling() float64 { return a.samplingFor(a.rate()) }

// powGrace is what verification actually requires: clients follow /v1/config
// with up to ~10 minutes of lag, so honest reports minted at the previous
// difficulty stay valid. Never below the floor.
func (a *adaptive) powGrace() int {
	return max(a.baseBits, a.powBits()-2)
}
