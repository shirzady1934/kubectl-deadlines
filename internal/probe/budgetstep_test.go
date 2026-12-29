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

func budgetTestLine() wire.Line {
	l := wire.Line{Type: "delta"}
	for i := 0; i < 100; i++ {
		l.Hists = append(l.Hists, wire.Hist{CG: 1, Addr: fmt.Sprintf("10.0.%d.%d", i/250, i%250+1), Port: 8080,
			Kind: wire.HServerDone, B: hist.Sparse{{10, 5}, {20, 3}}})
	}
	return l
}

// whose 30 s lines would fit: the design's first step is the 30 s period.
func TestBudgetEscalatesToSlowStepFirst(t *testing.T) {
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
	for pos := 0; pos < 6; pos++ {
		// budget: a 10 s line is 1.2x the share at this minute position
		periodsLeft := max(1, int((time.Minute-time.Duration(pos)*10*time.Second-time.Millisecond)/(10*time.Second)))
		budget := size * periodsLeft * 10 / 12
		r := &runner{cfg: Config{BudgetPerMin: budget, Period: 10 * time.Second}, cgroups: map[uint64]CgroupInfo{},
			budgetStart: time.Now().Add(-time.Duration(pos) * 10 * time.Second)}
		l = line()
		r.applyBudget(&l)
		// Under one line a minute merging is right: the 30 s line cannot fit.
		if budget >= size && r.step != stepSlow {
			t.Errorf("pos %d: step %d, want %d", pos, r.step, stepSlow)
		}
	}
}

// The reset tick lags less than the tick that started the minute: no reset,
// a seventh line in the minute.
func TestBudgetMinuteHasSixLines(t *testing.T) {
	l := budgetTestLine()
	size := (&runner{}).size(&l)
	budget := size * 100 / 15 // each line 15% of the minute's budget
	start := time.Now().Add(-time.Minute + 500*time.Microsecond)
	r := &runner{cfg: Config{BudgetPerMin: budget, Period: 10 * time.Second}, cgroups: map[uint64]CgroupInfo{},
		budgetStart: start, budgetUsed: 6 * size}
	if time.Since(r.budgetStart) >= time.Minute {
		t.Skip("slow")
	}
	r.applyBudget(&l)
	if r.step != stepNone {
		t.Errorf("a node at 90%% of its budget escalated to step %d", r.step)
	}
}
