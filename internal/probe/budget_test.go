// SPDX-License-Identifier: GPL-3.0-or-later

//go:build linux

package probe

import (
	"fmt"
	"testing"
	"time"

	"github.com/shirzady1934/kubectl-deadlines/internal/hist"
	"github.com/shirzady1934/kubectl-deadlines/internal/wire"
)

// Over budget, only client abandonments are sampled: caller-left records and
// failures feed Finding 1 and the calm periods, and are all kept.
func TestBudgetSamplesOnlyAbandonments(t *testing.T) {
	r := &runner{cfg: Config{BudgetPerMin: 1, Period: 10 * time.Second}, cgroups: map[uint64]CgroupInfo{},
		budgetStart: time.Now()}
	l := wire.Line{Type: "delta"}
	for i := 0; i < 500; i++ {
		l.Events = append(l.Events, wire.Event{Type: wire.EvClientAbandon, CG: 1, Addr: "10.0.0.1", D: 1})
		l.Events = append(l.Events, wire.Event{Type: wire.EvCallerLeft, CG: 1, Addr: "10.0.0.2", D: 1})
	}
	l.Events = append(l.Events, wire.Event{Type: wire.EvClientFailure, CG: 1, Addr: "10.0.0.3"})
	r.applyBudget(&l)
	n := map[uint8]int{}
	for _, e := range l.Events {
		n[e.Type]++
	}
	if n[wire.EvClientAbandon] != abandonCap || n[wire.EvCallerLeft] != 500 || n[wire.EvClientFailure] != 1 {
		t.Fatalf("kept %v", n)
	}
	if l.Budget == nil || l.Budget.SampledEvents != 300 {
		t.Fatalf("budget %+v", l.Budget)
	}
}

// At the 30 s step a histogram line holds three periods: it is judged
// against three periods' share of the minute's budget, so a line that fits
// does not push the budget on to the merge step.
func TestBudgetSlowStepLineFits(t *testing.T) {
	line := func() wire.Line {
		l := wire.Line{Type: "delta"}
		for i := 0; i < 100; i++ {
			l.Hists = append(l.Hists, wire.Hist{CG: 1, Addr: fmt.Sprintf("10.0.%d.%d", i/250, i%250+1), Port: 8080,
				Kind: wire.HServerDone, B: hist.Sparse{{10, 5}, {20, 3}}})
		}
		return l
	}
	probe := &runner{cfg: Config{BudgetPerMin: 1, Period: 10 * time.Second}}
	l := line()
	size := probe.size(&l)
	// The minute's budget is 4 lines: 4/5 of a line for each of the five
	// periods left at the minute's first line, under three periods' share
	// for a 30 s line.
	r := &runner{cfg: Config{BudgetPerMin: 4 * size, Period: 10 * time.Second}, cgroups: map[uint64]CgroupInfo{},
		budgetStart: time.Now(), step: stepSlow}
	l = line()
	r.applyBudget(&l)
	if r.step != stepSlow || len(l.Hists) != 100 {
		t.Fatalf("step %d, %d histograms kept", r.step, len(l.Hists))
	}
}
