// SPDX-License-Identifier: GPL-3.0-or-later

package analysis

import (
	"math"
	"math/rand"
	"testing"
	"time"

	"github.com/shirzady1934/kubectl-deadlines/internal/hist"
)

func addN(h *hist.H, d time.Duration, n int) {
	h[hist.Bucket(d)] += uint64(n)
}

func TestInferOneTimeout(t *testing.T) {
	var h hist.H
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 200; i++ {
		addN(&h, time.Second+time.Duration(rng.Intn(20))*time.Millisecond, 1) // dial jitter
	}
	for i := 0; i < 20; i++ {
		addN(&h, time.Duration(50+rng.Intn(2000))*time.Millisecond, 1) // noise
	}
	modes := InferTimeouts(&h, 20, 0.3)
	if len(modes) != 1 {
		t.Fatalf("modes = %+v", modes)
	}
	if d := modes[0].Median - time.Second; d < -50*time.Millisecond || d > 50*time.Millisecond {
		t.Errorf("median %v, want ≈ 1s", modes[0].Median)
	}
}

func TestInferTwoTimeouts(t *testing.T) {
	var h hist.H
	addN(&h, 100*time.Millisecond, 100)
	addN(&h, 2*time.Second, 80)
	modes := InferTimeouts(&h, 20, 0.3)
	if len(modes) != 2 || modes[0].Median > modes[1].Median {
		t.Fatalf("modes = %+v", modes)
	}
}

func TestInferNoneWhenVaried(t *testing.T) {
	var h hist.H
	for ms := 10; ms < 5000; ms += 97 {
		addN(&h, time.Duration(ms)*time.Millisecond, 1)
	}
	if m := InferTimeouts(&h, 20, 0.3); len(m) != 0 {
		t.Fatalf("modes = %+v", m)
	}
	var few hist.H
	addN(&few, time.Second, 5)
	if m := InferTimeouts(&few, 20, 0.3); m != nil {
		t.Fatal("inferred from 5 abandonments")
	}
}

func TestInferShortTimeout(t *testing.T) {
	var h hist.H
	addN(&h, 3*time.Millisecond, 50)
	modes := InferTimeouts(&h, 20, 0.3)
	if len(modes) != 1 || modes[0].Median > 4*time.Millisecond {
		t.Fatalf("modes = %+v", modes)
	}
}

func TestSurvivalHealthyEdge(t *testing.T) {
	var done, cens hist.H
	addN(&done, 10*time.Millisecond, 1000)
	s := SurvivalAt(&done, &cens, 950*time.Millisecond)
	if s.S != 0 || s.N != 1000 {
		t.Fatalf("%+v", s)
	}
	want := 1 - math.Pow(0.025, 1.0/1000)
	if math.Abs(s.Hi-want) > 1e-12 || s.Hi >= 0.01 {
		t.Fatalf("upper bound %v, want %v (< 1%%)", s.Hi, want)
	}
}

func TestSurvival368Threshold(t *testing.T) {
	var cens hist.H
	for _, n := range []int{367, 368} {
		var done hist.H
		addN(&done, 10*time.Millisecond, n)
		s := SurvivalAt(&done, &cens, time.Second)
		below := s.Hi < 0.01
		if (n == 368) != below {
			t.Errorf("n=%d: upper bound %.6f", n, s.Hi)
		}
	}
}

func TestSurvivalInvertedWithCensoring(t *testing.T) {
	// 2% of requests run 2 s; the caller abandons them at 1 s (censored at
	// ≈ 1 s, in t*'s bucket or after). T = 1 s, t* = 950 ms.
	var done, cens hist.H
	addN(&done, 20*time.Millisecond, 9800)
	addN(&cens, 1*time.Second, 200)
	tstar := time.Second - Tolerance(time.Second)
	s := SurvivalAt(&done, &cens, tstar)
	if s.Lo < 0.01 {
		t.Fatalf("inversion not detected: %+v", s)
	}
}

func TestSurvivalCensoredBeforeTStar(t *testing.T) {
	var done, cens hist.H
	addN(&done, 20*time.Millisecond, 100)
	addN(&cens, 100*time.Millisecond, 50) // left before t*: status unknown
	s := SurvivalAt(&done, &cens, time.Second)
	if s.N != 100 {
		t.Fatalf("known = %d, want 100", s.N)
	}
}

func TestKMMedian(t *testing.T) {
	evs := []Event{{D: 10 * time.Millisecond}, {D: 20 * time.Millisecond}, {D: 30 * time.Millisecond}}
	if m, ok := KMMedian(evs); !ok || m != 20*time.Millisecond {
		t.Fatalf("median %v %v", m, ok)
	}
	// 6 censored early, 4 events at 2 s: the median is defined (2 s).
	var mix []Event
	for i := 1; i <= 6; i++ {
		mix = append(mix, Event{D: time.Duration(i) * 5 * time.Millisecond, Censored: true})
	}
	for i := 0; i < 4; i++ {
		mix = append(mix, Event{D: 2 * time.Second})
	}
	if m, ok := KMMedian(mix); !ok || m != 2*time.Second {
		t.Fatalf("median %v %v", m, ok)
	}
	// mostly censored, curve stays above 0.5
	open := []Event{{D: time.Second}, {D: 3 * time.Second, Censored: true}, {D: 4 * time.Second, Censored: true}}
	if m, ok := KMMedian(open); ok || m != 4*time.Second {
		t.Fatalf("≥ x: %v %v", m, ok)
	}
}
