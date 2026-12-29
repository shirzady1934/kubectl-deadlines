// SPDX-License-Identifier: GPL-3.0-or-later

// Package analysis turns the probes' histograms and events into edges and
// findings (docs/design.md, "Analysis").
package analysis

import (
	"math"
	"sort"
	"time"

	"github.com/shirzady1934/kubectl-deadlines/internal/hist"
)

// Mode is one inferred timeout.
type Mode struct {
	Median time.Duration
	Share  float64 // share of abandonments in the band
	Count  uint64
}

// band returns the mode band width for a median: max(5% of it, 5 ms).
func band(median time.Duration) time.Duration {
	w := median / 20
	if w < 5*time.Millisecond {
		w = 5 * time.Millisecond
	}
	return w
}

// Tolerance is the inference tolerance of a timeout: max(5%, 5 ms).
func Tolerance(t time.Duration) time.Duration { return band(t) }

type mass struct {
	at time.Duration
	n  uint64
}

func masses(h *hist.H) []mass {
	var m []mass
	for i, c := range h {
		if c > 0 {
			m = append(m, mass{hist.Mid(i), c})
		}
	}
	return m
}

// InferTimeouts finds up to two non-overlapping modes in the abandonment
// durations: bands of width max(5% of their median, 5 ms) holding at least
// minShare of the abandonments. It returns nil when total < minCount.
func InferTimeouts(h *hist.H, minCount uint64, minShare float64) []Mode {
	total := h.Total()
	if total == 0 || total < minCount {
		return nil
	}
	ms := masses(h)
	used := make([]bool, len(ms))
	var modes []Mode
	for len(modes) < 2 {
		best, bestLo, bestHi := uint64(0), -1, -1
		for i := range ms {
			if used[i] {
				continue
			}
			// a band anchored at ms[i]: grow while within width of its median
			var n uint64
			j := i
			for j < len(ms) && !used[j] {
				w := band(ms[i].at + (ms[j].at-ms[i].at)/2)
				if ms[j].at-ms[i].at > w {
					break
				}
				n += ms[j].n
				j++
			}
			if n > best {
				best, bestLo, bestHi = n, i, j
			}
		}
		if bestLo < 0 || float64(best)/float64(total) < minShare {
			break
		}
		// weighted median of the band
		var acc uint64
		med := ms[bestLo].at
		for k := bestLo; k < bestHi; k++ {
			acc += ms[k].n
			if acc*2 >= best {
				med = ms[k].at
				break
			}
		}
		for k := bestLo; k < bestHi; k++ {
			used[k] = true
		}
		modes = append(modes, Mode{Median: med, Share: float64(best) / float64(total), Count: best})
	}
	sort.Slice(modes, func(i, j int) bool { return modes[i].Median < modes[j].Median })
	return modes
}

// Surv is a Kaplan–Meier survival estimate at a point, with a 95% interval.
type Surv struct {
	S, Lo, Hi float64
	N         uint64 // requests whose status at the point is known
	Censored  uint64
	AtRisk    uint64
}

// SurvivalAt estimates P(T > t) from completed and right-censored durations
// (as histograms). Within a bucket completions come before censorings; the
// estimate is read at the upper edge of the bucket holding t, and censorings
// in that bucket count as known survivors. The interval is the log-log
// (Kalbfleisch–Prentice) interval, or the exact one-sided 97.5% bounds when
// nothing or everything survives.
func SurvivalAt(done, cens *hist.H, t time.Duration) Surv {
	tb := hist.Bucket(t)
	var n, censTotal uint64
	for i := 0; i < hist.NBuckets; i++ {
		n += done[i] + cens[i]
		censTotal += cens[i]
	}
	s := 1.0
	var greenwood float64
	atRisk := n
	var censBefore uint64
	for i := 0; i <= tb && i < hist.NBuckets; i++ {
		d := done[i]
		if d > 0 && atRisk > 0 {
			s *= 1 - float64(d)/float64(atRisk)
			if atRisk > d {
				greenwood += float64(d) / (float64(atRisk) * float64(atRisk-d))
			}
		}
		atRisk -= d
		if i < tb {
			atRisk -= cens[i]
			censBefore += cens[i]
		}
	}
	known := n - censBefore
	res := Surv{S: s, N: known, Censored: censTotal, AtRisk: atRisk}
	if known == 0 {
		res.Lo, res.Hi = 0, 1
		return res
	}
	switch {
	case s <= 0:
		res.Lo, res.Hi = 0, 1-math.Pow(0.025, 1/float64(known))
	case s >= 1:
		res.Lo, res.Hi = math.Pow(0.025, 1/float64(known)), 1
	default:
		// log-log interval
		se := math.Sqrt(greenwood) / math.Abs(math.Log(s))
		z := 1.96
		res.Lo = math.Pow(s, math.Exp(z*se))
		res.Hi = math.Pow(s, math.Exp(-z*se))
	}
	return res
}

// Event is one duration that ended in an event or was censored.
type Event struct {
	D        time.Duration
	Censored bool
}

// KMMedian returns the Kaplan–Meier median of durations with right
// censoring. When the curve never falls to 0.5 it returns the longest
// follow-up and ok=false ("≥ x").
func KMMedian(evs []Event) (median time.Duration, ok bool) {
	if len(evs) == 0 {
		return 0, false
	}
	sort.Slice(evs, func(i, j int) bool {
		if evs[i].D == evs[j].D {
			return !evs[i].Censored && evs[j].Censored // events before censorings
		}
		return evs[i].D < evs[j].D
	})
	s := 1.0
	atRisk := len(evs)
	var longest time.Duration
	for _, e := range evs {
		if e.D > longest {
			longest = e.D
		}
		if !e.Censored {
			s *= 1 - 1/float64(atRisk)
			if s <= 0.5 {
				return e.D, true
			}
		}
		atRisk--
	}
	return longest, false
}
