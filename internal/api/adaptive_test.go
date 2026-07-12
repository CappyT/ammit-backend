package api

import (
	"testing"

	"github.com/CappyT/ammit-backend/internal/publish"
)

func TestAdaptivePowAndSampling(t *testing.T) {
	a := newAdaptive(16)
	cases := []struct {
		rpm      float64
		bits     int
		grace    int
		sampling float64
	}{
		{0, 16, 16, 1},
		{60, 16, 16, 1},
		{120, 17, 16, 0.5},   // 2× target → +1 bit, half sampling
		{6000, 23, 21, 0.01}, // 100× target → +7 bits, sampling floors at 0.05
		{1e9, 24, 22, 0.05},  // cap at floor+8
	}
	for _, c := range cases {
		if got := a.bitsFor(c.rpm); got != c.bits {
			t.Errorf("rpm=%.0f: bits=%d, want %d", c.rpm, got, c.bits)
		}
		if got := max(a.baseBits, a.bitsFor(c.rpm)-2); got != c.grace {
			t.Errorf("rpm=%.0f: grace=%d, want %d", c.rpm, got, c.grace)
		}
		got := a.samplingFor(c.rpm)
		want := c.sampling
		if want == 0.01 {
			want = 0.05 // floored
		}
		if got < want-0.001 || got > want+0.001 {
			t.Errorf("rpm=%.0f: sampling=%.3f, want %.3f", c.rpm, got, want)
		}
	}
}

func TestQuorums(t *testing.T) {
	cases := []struct {
		active, cfgI, cfgB, wantI, wantB int
	}{
		{0, 0, 0, 3, 3},        // empty population → floor
		{100, 0, 0, 3, 3},      // sqrt(100)/4 = 2.5 → floor 3
		{10_000, 0, 0, 25, 13}, // sqrt(10k)/4 = 25
		{1_000_000, 0, 0, 50, 25}, // capped
		{1_000_000, 5, 0, 5, 3},   // explicit installs override, buckets derived
		{10, 4, 9, 4, 9},          // both explicit
	}
	for _, c := range cases {
		i, b := publish.Quorums(c.active, c.cfgI, c.cfgB)
		if i != c.wantI || b != c.wantB {
			t.Errorf("active=%d cfg=%d/%d: got %d/%d, want %d/%d", c.active, c.cfgI, c.cfgB, i, b, c.wantI, c.wantB)
		}
	}
}

func TestSpikeGuardRelative(t *testing.T) {
	s := newSpikeGuard(0) // auto: max(10, 5% of hourly total)
	// Background chatter across many artists.
	for i := 0; i < 300; i++ {
		if s.hit("artist-" + string(rune('a'+i%26))) {
			t.Fatalf("background artist tripped at i=%d", i)
		}
	}
	// One artist hammered: threshold is now ceil(5% of total) ≈ 16+.
	fired := 0
	for i := 0; i < 40; i++ {
		if s.hit("target") {
			fired++
		}
	}
	if fired != 1 {
		t.Fatalf("target fired %d times, want exactly 1", fired)
	}
}
