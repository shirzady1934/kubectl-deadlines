// SPDX-License-Identifier: GPL-3.0-or-later

package analysis

import (
	"testing"
	"time"

	"github.com/shirzady1934/kubectl-deadlines/internal/hist"
	"github.com/shirzady1934/kubectl-deadlines/internal/identity"
	"github.com/shirzady1934/kubectl-deadlines/internal/wire"
)

// Two payments pods on two nodes; n1 is at budget step 1 (30 s histogram
// lines), n2 at step 0. pay-1 (n1) has 3% of requests past checkout's 1 s
// timeout, pay-2 (n2) none. checkout (n3) calls the Service VIP; half its
// calls go to each pod, so 1.5% of its requests outlast its timeout.
func mixedStep(t *testing.T, n1Slow bool) EdgeReport {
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
	var d1, c1, d2, cd, ab hist.H
	if n1Slow {
		d1[hist.Bucket(15*time.Millisecond)] = 2910
		c1[hist.Bucket(time.Second)] = 90
	} else {
		d1[hist.Bucket(15*time.Millisecond)] = 3000
	}
	d2[hist.Bucket(15*time.Millisecond)] = 1000
	cd[hist.Bucket(16*time.Millisecond)] = 1970
	if n1Slow {
		ab[hist.Bucket(time.Second)] = 30
	}
	for p := 1; p <= 60; p++ {
		wall := t0.Add(time.Duration(p) * 10 * time.Second)
		l1 := wire.Line{Type: "delta", Node: "n1", Wall: wall.UnixNano(), Budget: &wire.Budget{Step: 1}}
		if p%3 == 0 {
			l1.Hists = []wire.Hist{{CG: 2, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerDone, B: d1.ToSparse()}}
			if n1Slow {
				l1.Hists = append(l1.Hists, wire.Hist{CG: 2, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerCensored, B: c1.ToSparse()})
			}
		}
		if n1Slow {
			for i := 0; i < 30; i++ {
				l1.Events = append(l1.Events, wire.Event{Type: wire.EvCallerLeft, Kind: wire.RxStop, Role: wire.RoleServer,
					CG: 2, Addr: "10.0.0.1", Port: 8080, T: wall.Add(-time.Second).UnixNano(), D: int64(time.Second), R: int64(100 * time.Microsecond)})
			}
		}
		l2 := wire.Line{Type: "delta", Node: "n2", Wall: wall.UnixNano(), Hists: []wire.Hist{
			{CG: 3, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerDone, B: d2.ToSparse()}}}
		l3 := wire.Line{Type: "delta", Node: "n3", Wall: wall.UnixNano(), Hists: []wire.Hist{
			{CG: 1, Addr: "10.96.0.10", Port: 80, Kind: wire.HClientDone, B: cd.ToSparse()}}}
		if n1Slow {
			l3.Hists = append(l3.Hists, wire.Hist{CG: 1, Addr: "10.96.0.10", Port: 80, Kind: wire.HClientAbandon, B: ab.ToSparse()})
		}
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

// pay-1's requests are 3% past t*: the edge (half its traffic) is 1.5%.
func TestMixedBudgetStepsCalm(t *testing.T) {
	e := mixedStep(t, true)
	t.Logf("%+v", e.Inversions)
	if len(e.Inversions) != 1 || e.Inversions[0].Verdict != Inversion {
		t.Fatalf("want inversion (1.5%% of the edge's requests outlast 1 s), got %+v", e.Inversions)
	}
}

// Control: neither pod is slow.
func TestMixedBudgetStepsControl(t *testing.T) {
	e := mixedStep(t, false)
	if len(e.Inversions) != 0 {
		t.Fatalf("no abandonments, no T: %+v", e.Inversions)
	}
}

// n1 at budget step 2 (server keys merged, 10 s lines), n2 at step 0.
// pay-1 (n1) has 3% past 1 s, pay-2 (n2) none: checkout's edge is 1.5%.
func TestMixedMergeJudgedPooled(t *testing.T) {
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
	var d1, c1, d2, cd, ab hist.H
	d1[hist.Bucket(15*time.Millisecond)] = 970
	c1[hist.Bucket(time.Second)] = 30
	d2[hist.Bucket(15*time.Millisecond)] = 1000
	cd[hist.Bucket(16*time.Millisecond)] = 1970
	ab[hist.Bucket(time.Second)] = 30
	for p := 1; p <= 60; p++ {
		wall := t0.Add(time.Duration(p) * 10 * time.Second)
		l1 := wire.Line{Type: "delta", Node: "n1", Wall: wall.UnixNano(), Budget: &wire.Budget{Step: 2}, Hists: []wire.Hist{
			{CG: 2, Addr: wire.MergedAddr, Port: 8080, Kind: wire.HServerDone, B: d1.ToSparse()},
			{CG: 2, Addr: wire.MergedAddr, Port: 8080, Kind: wire.HServerCensored, B: c1.ToSparse()}}}
		for i := 0; i < 30; i++ {
			l1.Events = append(l1.Events, wire.Event{Type: wire.EvCallerLeft, Kind: wire.RxStop, Role: wire.RoleServer,
				CG: 2, Addr: "10.0.0.1", Port: 8080, T: wall.Add(-time.Second).UnixNano(), D: int64(time.Second), R: int64(100 * time.Microsecond)})
		}
		l2 := wire.Line{Type: "delta", Node: "n2", Wall: wall.UnixNano(), Hists: []wire.Hist{
			{CG: 3, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerDone, B: d2.ToSparse()}}}
		l3 := wire.Line{Type: "delta", Node: "n3", Wall: wall.UnixNano(), Hists: []wire.Hist{
			{CG: 1, Addr: "10.96.0.10", Port: 80, Kind: wire.HClientDone, B: cd.ToSparse()},
			{CG: 1, Addr: "10.96.0.10", Port: 80, Kind: wire.HClientAbandon, B: ab.ToSparse()}}}
		lines = append(lines, l1, l2, l3)
	}
	r := Analyze(lines, tl, DefaultOptions())
	for _, e := range r.Edges {
		t.Logf("%s sides=%s inv=%+v", e.Key, e.Sides, e.Inversions)
	}
	for _, e := range r.Edges {
		if e.Key.Caller == "shop/Deployment/checkout" && e.Key.Callee == "shop/svc/payments" {
			if len(e.Inversions) != 1 || e.Inversions[0].Verdict == NoInversion {
				t.Fatalf("checkout's edge: %+v", e.Inversions)
			}
			return
		}
	}
	t.Fatal("no edge")
}
