// SPDX-License-Identifier: GPL-3.0-or-later

package analysis

import (
	"testing"
	"time"

	"github.com/shirzady1934/kubectl-deadlines/internal/hist"
	"github.com/shirzady1934/kubectl-deadlines/internal/identity"
	"github.com/shirzady1934/kubectl-deadlines/internal/wire"
)

// pay-1 on n1, pay-2 on n2, checkout (1 s timeout) on n3; all at step 0.
// A storm in slots 30..32 doubles inbound; 40% of pay-2's storm requests
// outlast the timeout. n2's line for slot lostSlot never arrives (a log
// stream gap); its counts come back in the final totals.
func lostLineStorm(t *testing.T, lag time.Duration, lostSlot int) InversionFinding {
	return lostLineStormN(t, lag, lostSlot, 60)
}
func lostLineStormN(t *testing.T, lag time.Duration, lostSlot, n int) InversionFinding {
	t0 := time.Unix(1_800_000_000/30*30, 0)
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
	var tot2d, tot2c hist.H
	var lostEvents []wire.Event

	for tick := 1; tick <= n; tick++ {
		slot := tick - 1
		wall := t0.Add(time.Duration(tick)*10*time.Second + lag)
		rate := uint64(1000)
		if storm(slot) {
			rate = 2000
		}
		var d1 hist.H
		d1[hist.Bucket(15*time.Millisecond)] = rate
		l1 := wire.Line{Type: "delta", Node: "n1", Wall: wall.UnixNano(),
			Hists: []wire.Hist{{CG: 2, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerDone, B: d1.ToSparse()}}}
		var d2, c2 hist.H
		l2 := wire.Line{Type: "delta", Node: "n2", Wall: wall.UnixNano()}
		if storm(slot) {
			slow := rate * 4 / 10
			d2[hist.Bucket(15*time.Millisecond)] = rate - slow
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
		tot2d.Add(&d2)
		tot2c.Add(&c2)
		var cd, ab hist.H
		cd[hist.Bucket(16*time.Millisecond)] = 2*rate - 30
		ab[hist.Bucket(time.Second)] = 30
		l3 := wire.Line{Type: "delta", Node: "n3", Wall: wall.UnixNano(), Hists: []wire.Hist{
			{CG: 1, Addr: "10.96.0.10", Port: 80, Kind: wire.HClientDone, B: cd.ToSparse()},
			{CG: 1, Addr: "10.96.0.10", Port: 80, Kind: wire.HClientAbandon, B: ab.ToSparse()}}}
		prev := wall.Add(-10 * time.Second).UnixNano()
		if tick > 1 {
			l1.Since, l2.Since, l3.Since = prev, prev, prev
		}
		if slot == lostSlot {
			lostEvents = append(lostEvents, l2.Events...)
			lines = append(lines, l1, l3)
			continue
		}
		lines = append(lines, l1, l2, l3)
	}
	_ = lostEvents
	end := t0.Add(time.Duration(n)*10*time.Second + time.Second)
	fin := []wire.Hist{{CG: 3, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerDone, B: tot2d.ToSparse()}}
	if tot2c.Total() > 0 {
		fin = append(fin, wire.Hist{CG: 3, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerCensored, B: tot2c.ToSparse()})
	}
	lines = append(lines, wire.Line{Type: "final", Node: "n2", Wall: end.UnixNano(), Ended: true, Hists: fin})
	r := Analyze(lines, tl, DefaultOptions())
	for _, e := range r.Edges {
		if e.Key.Caller == "shop/Deployment/checkout" && e.Key.Callee == "shop/svc/payments" {
			return e.Inversions[0]
		}
	}
	t.Fatal("no edge")
	return InversionFinding{}
}

func TestLostLineBeforeStorm(t *testing.T) {
	for _, lost := range []int{-1, 29, 30, 33} {
		for _, lag := range []time.Duration{300 * time.Microsecond, 3 * time.Millisecond, -300 * time.Millisecond} {
			f := lostLineStorm(t, lag, lost)
			if f.Verdict == Inversion || f.Surv > 0.002 {
				t.Errorf("lost slot %d lag %v: %s surv %.4f [%.4f, %.4f]", lost, lag, f.Verdict, f.Surv, f.Lo, f.Hi)
			}
		}
	}
}

func TestLostLineBeforeStormShort(t *testing.T) {
	for _, n := range []int{34, 36, 40, 60} {
		f := lostLineStormN(t, 300*time.Microsecond, 29, n)
		g := lostLineStormN(t, 300*time.Microsecond, -1, n)
		for _, x := range []InversionFinding{f, g} {
			if x.Verdict == Inversion || x.Surv > 0.002 {
				t.Errorf("periods %d: %s surv %.4f [%.4f, %.4f]", n, x.Verdict, x.Surv, x.Lo, x.Hi)
			}
		}
	}
}
