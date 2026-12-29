// SPDX-License-Identifier: GPL-3.0-or-later

package analysis

import (
	"testing"
	"time"

	"github.com/shirzady1934/kubectl-deadlines/internal/hist"
	"github.com/shirzady1934/kubectl-deadlines/internal/identity"
	"github.com/shirzady1934/kubectl-deadlines/internal/wire"
)

// twoNodeStep: pay-1 on n1 and pay-2 on n2, both at budget step 1 (30 s lines),
// with the given tick phases (which 10 s tick of three carries the
// histograms) and tick lag (the probe's ticker fires just after the
// wall-clock multiple). pay-2 has 3% of requests past checkout's 1 s timeout.
func twoNodeStep(t *testing.T, phase1, phase2 int, lag time.Duration) EdgeReport {
	t0 := time.Unix(1_800_000_000, 0)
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
	var d1, d2, c2, cd, ab hist.H
	d1[hist.Bucket(15*time.Millisecond)] = 3000
	d2[hist.Bucket(15*time.Millisecond)] = 2910
	c2[hist.Bucket(time.Second)] = 90
	cd[hist.Bucket(16*time.Millisecond)] = 1970
	ab[hist.Bucket(time.Second)] = 30
	for p := 1; p <= 60; p++ {
		wall := t0.Add(time.Duration(p)*10*time.Second + lag)
		l1 := wire.Line{Type: "delta", Node: "n1", Wall: wall.UnixNano(), Budget: &wire.Budget{Step: 1}}
		if p%3 == phase1 {
			l1.Hists = []wire.Hist{{CG: 2, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerDone, B: d1.ToSparse()}}
		}
		l2 := wire.Line{Type: "delta", Node: "n2", Wall: wall.UnixNano(), Budget: &wire.Budget{Step: 1}}
		if p%3 == phase2 {
			l2.Hists = []wire.Hist{
				{CG: 3, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerDone, B: d2.ToSparse()},
				{CG: 3, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerCensored, B: c2.ToSparse()}}
		}
		for i := 0; i < 30; i++ {
			l2.Events = append(l2.Events, wire.Event{Type: wire.EvCallerLeft, Kind: wire.RxStop, Role: wire.RoleServer,
				CG: 3, Addr: "10.0.0.1", Port: 8080, T: wall.Add(-time.Second).UnixNano(), D: int64(time.Second), R: int64(100 * time.Microsecond)})
		}
		l3 := wire.Line{Type: "delta", Node: "n3", Wall: wall.UnixNano(), Hists: []wire.Hist{
			{CG: 1, Addr: "10.96.0.10", Port: 80, Kind: wire.HClientDone, B: cd.ToSparse()},
			{CG: 1, Addr: "10.96.0.10", Port: 80, Kind: wire.HClientAbandon, B: ab.ToSparse()}}}
		lines = append(lines, l1, l2, l3)
	}
	r := Analyze(lines, tl, DefaultOptions())
	for _, e := range r.Edges {
		if e.Key.Caller == "shop/Deployment/checkout" && e.Key.Callee == "shop/svc/payments" {
			return e
		}
	}
	t.Fatalf("no edge: %+v", r.Edges)
	return EdgeReport{}
}

func TestStep1NodesTickLag(t *testing.T) {
	for _, c := range []struct {
		name           string
		phase1, phase2 int
		lag            time.Duration
	}{
		{"same phase, exact ticks", 0, 0, 0},
		{"other phase, exact ticks", 0, 1, 0},
		{"same phase, 300us lag", 0, 0, 300 * time.Microsecond},
		{"other phase, 300us lag", 0, 1, 300 * time.Microsecond},
		{"other phase 2, 300us lag", 0, 2, 300 * time.Microsecond},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := twoNodeStep(t, c.phase1, c.phase2, c.lag)
			t.Logf("%+v", e.Inversions)
			if len(e.Inversions) != 1 || e.Inversions[0].Verdict != Inversion {
				t.Errorf("want inversion, got %+v", e.Inversions)
			}
		})
	}
}
