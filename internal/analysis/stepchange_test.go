// SPDX-License-Identifier: GPL-3.0-or-later

package analysis

import (
	"testing"
	"time"

	"github.com/shirzady1934/kubectl-deadlines/internal/hist"
	"github.com/shirzady1934/kubectl-deadlines/internal/identity"
	"github.com/shirzady1934/kubectl-deadlines/internal/wire"
)

// stepChangeStorm: pay-1 on n1, pay-2 on n2, checkout (1 s timeout) on n3. A storm
// in periods 31..33 (wall slots 3m-3..3m-1 with m=11) doubles inbound on
// both pods; 40% of pay-2's storm requests outlast the timeout. The storm
// pushes n1 over its byte budget on the tick that ends slot 31 (31%3 == 1),
// so n1's next histogram line comes at the 30 s snapshot (tick 33 -> wall
// 330 s): a 20 s line covering slots 31 and 32 (of tick numbering: wall
// 310..330). n1 stays at step 1 (30 s lines). n2 stays at step 0.
func stepChangeStorm(t *testing.T, lag time.Duration, nPeriods int) (InversionFinding, map[int64]float64) {
	t0 := time.Unix(1_800_000_000/30*30, 0) // a multiple of 30 s
	tl := identity.New()
	pay1 := identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "pay-1", Workload: "Deployment/payments", PodUID: "u-pay1"}
	pay2 := identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "pay-2", Workload: "Deployment/payments", PodUID: "u-pay2"}
	co := identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout", PodUID: "u-co"}
	tl.SetPod(&identity.Pod{UID: "u-pay1", Namespace: "shop", Name: "pay-1", Workload: "Deployment/payments", IPs: []string{"10.0.0.2"}})
	tl.SetPod(&identity.Pod{UID: "u-pay2", Namespace: "shop", Name: "pay-2", Workload: "Deployment/payments", IPs: []string{"10.0.0.3"}})
	tl.SetPod(&identity.Pod{UID: "u-co", Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout", IPs: []string{"10.0.0.1"}})
	tl.Assign("10.0.0.2", pay1, t0.Add(-time.Hour))
	tl.Assign("10.0.0.3", pay2, t0.Add(-time.Hour))
	tl.Assign("10.0.0.1", co, t0.Add(-time.Hour))
	tl.Assign("10.96.0.10", identity.Owner{Kind: identity.KindService, Namespace: "shop", Name: "payments"}, t0.Add(-time.Hour))
	tl.SetServicePorts("shop", "payments", []identity.ServicePort{
		{Namespace: "shop", Service: "payments", Port: 80, Target: 8080, PodIP: "10.0.0.2", PodUID: "u-pay1"},
		{Namespace: "shop", Service: "payments", Port: 80, Target: 8080, PodIP: "10.0.0.3", PodUID: "u-pay2"}})
	lines := []wire.Line{
		{Type: "header", Node: "n1", Cgroups: []wire.Cgroup{{ID: 2, PodUID: "u-pay1", Container: "c2"}}},
		{Type: "header", Node: "n2", Cgroups: []wire.Cgroup{{ID: 3, PodUID: "u-pay2", Container: "c3"}}},
		{Type: "header", Node: "n3", Cgroups: []wire.Cgroup{{ID: 1, PodUID: "u-co", Container: "c1"}}},
	}
	storm := func(slot int) bool { return slot >= 30 && slot <= 32 }
	// n1 accumulates its server completions between snapshots.
	var acc1 hist.H
	var lastSnap1 int64
	for tick := 1; tick <= nPeriods; tick++ {
		slot := tick - 1 // the 10 s slot this tick's line ends
		wall := t0.Add(time.Duration(tick)*10*time.Second + lag)
		rate := uint64(1000)
		if storm(slot) {
			rate = 2000
		}
		acc1[hist.Bucket(15*time.Millisecond)] += rate
		l1 := wire.Line{Type: "delta", Node: "n1", Wall: wall.UnixNano()}
		step1 := tick > 31 // escalated on tick 31 (31%3 == 1)
		if step1 {
			l1.Budget = &wire.Budget{Step: 1}
		}
		if !step1 || tick%3 == 0 {
			l1.Hists = []wire.Hist{{CG: 2, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerDone, B: acc1.ToSparse()}}
			if lastSnap1 != 0 {
				l1.Since = lastSnap1
			}
			lastSnap1 = wall.UnixNano()
			acc1 = hist.H{}
		}
		var d2 hist.H
		l2 := wire.Line{Type: "delta", Node: "n2", Wall: wall.UnixNano()}
		if storm(slot) {
			slow := rate * 4 / 10
			d2[hist.Bucket(15*time.Millisecond)] = rate - slow
			var c2 hist.H
			c2[hist.Bucket(time.Second)] = slow
			l2.Hists = []wire.Hist{{CG: 3, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerDone, B: d2.ToSparse()},
				{CG: 3, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerCensored, B: c2.ToSparse()}}
			for i := uint64(0); i < slow; i++ {
				l2.Events = append(l2.Events, wire.Event{Type: wire.EvCallerLeft, Kind: wire.RxRespond, Role: wire.RoleServer,
					CG: 3, Addr: "10.0.0.1", Port: 8080, T: wall.Add(-5 * time.Second).UnixNano(), D: int64(time.Second), R: int64(2 * time.Second)})
			}
		} else {
			d2[hist.Bucket(15*time.Millisecond)] = rate
			l2.Hists = []wire.Hist{{CG: 3, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerDone, B: d2.ToSparse()}}
		}
		var cd, ab hist.H
		cd[hist.Bucket(16*time.Millisecond)] = 2*rate - 30
		ab[hist.Bucket(time.Second)] = 30
		l3 := wire.Line{Type: "delta", Node: "n3", Wall: wall.UnixNano(), Hists: []wire.Hist{
			{CG: 1, Addr: "10.96.0.10", Port: 80, Kind: wire.HClientDone, B: cd.ToSparse()},
			{CG: 1, Addr: "10.96.0.10", Port: 80, Kind: wire.HClientAbandon, B: ab.ToSparse()}}}
		lines = append(lines, l1, l2, l3)
	}
	r := Analyze(lines, tl, DefaultOptions())
	for _, e := range r.Edges {
		if e.Key.Caller == "shop/Deployment/checkout" && e.Key.Callee == "shop/svc/payments" {
			return e.Inversions[0], nil
		}
	}
	t.Fatal("no edge")
	return InversionFinding{}, nil
}

func TestStepChange20sLine(t *testing.T) {
	for _, lag := range []time.Duration{0, -300 * time.Millisecond, 300 * time.Microsecond, 3 * time.Millisecond} {
		f, _ := stepChangeStorm(t, lag, 60)
		if f.Verdict == Inversion || f.Surv > 0.002 {
			t.Errorf("lag %v: %s surv %.4f [%.4f, %.4f]: the storm period leaked into the calm estimate", lag, f.Verdict, f.Surv, f.Lo, f.Hi)
		}
	}
}

func TestStepChange20sLineShort(t *testing.T) {
	for _, n := range []int{34, 36, 40} {
		for _, lag := range []time.Duration{-300 * time.Millisecond, 300 * time.Microsecond} {
			f, _ := stepChangeStorm(t, lag, n)
			if f.Verdict == Inversion || f.Surv > 0.002 {
				t.Errorf("periods %d lag %v: %s surv %.4f [%.4f, %.4f]", n, lag, f.Verdict, f.Surv, f.Lo, f.Hi)
			}
		}
	}
}
