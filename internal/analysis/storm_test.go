// SPDX-License-Identifier: GPL-3.0-or-later

package analysis

import (
	"testing"
	"time"

	"github.com/shirzady1934/kubectl-deadlines/internal/hist"
	"github.com/shirzady1934/kubectl-deadlines/internal/wire"
)

// A short storm (periods 10-12): payments' inbound is +40%, and 10% of the
// storm's requests run past checkout's 1 s timeout. Calm periods have none.
// Walls are taken as the probe takes them: time.Now() just after the tick.
func stormScenario(t *testing.T, jitter time.Duration) InversionFinding {
	t0 := time.Unix(1_800_000_000, 0)
	lines, tl := scenario(t0)
	for i := range lines {
		l := &lines[i]
		if l.Type != "delta" {
			continue
		}
		p := i - 1
		storm := p == 10
		l.Wall += int64(jitter)
		l.Events = nil
		for j := range l.Hists {
			h := &l.Hists[j]
			if h.Kind == wire.HServerDone {
				var sd hist.H
				if storm {
					sd[hist.Bucket(15*time.Millisecond)] = 1015
				} else {
					sd[hist.Bucket(15*time.Millisecond)] = 1000
				}
				h.B = sd.ToSparse()
			}
		}
		if storm {
			var sc hist.H
			sc[hist.Bucket(2*time.Second)] = 435
			l.Hists = append(l.Hists, wire.Hist{CG: 2, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerCensored, B: sc.ToSparse()})
			for k := 0; k < 435; k++ {
				l.Events = append(l.Events, wire.Event{Type: wire.EvCallerLeft, Kind: wire.RxRespond, Role: wire.RoleServer,
					CG: 2, Addr: "10.0.0.1", Port: 8080, T: l.Wall - int64(time.Second), D: int64(time.Second), R: int64(2 * time.Second)})
			}
		}
	}
	r := Analyze(lines, tl, DefaultOptions())
	for _, e := range r.Edges {
		if e.Key.Caller == "shop/Deployment/checkout" && e.Key.Callee == "shop/svc/payments" {
			return e.Inversions[0]
		}
	}
	t.Fatal("no edge")
	return InversionFinding{}
}

func TestStormExactTimes(t *testing.T) {
	f := stormScenario(t, 0)
	t.Logf("%+v", f)
	if f.Verdict != NoInversion {
		t.Fatalf("storm periods leaked into the calm estimate")
	}
}

func TestStormLaggedTimes(t *testing.T) {
	f := stormScenario(t, 3*time.Millisecond)
	t.Logf("%+v", f)
	if f.Verdict != NoInversion {
		t.Fatalf("storm periods leaked into the calm estimate")
	}
}
