// SPDX-License-Identifier: GPL-3.0-or-later

package analysis

import (
	"testing"
	"time"

	"github.com/shirzady1934/kubectl-deadlines/internal/hist"
	"github.com/shirzady1934/kubectl-deadlines/internal/identity"
	"github.com/shirzady1934/kubectl-deadlines/internal/wire"
)

// A callee pod replaced during the window (a rollout) keeps its data on the
// Service's edge: the slow pod's inversion is not split off onto a
// "callee only" edge.
func TestRolloutKeepsOneEdge(t *testing.T) {
	rollout(t, false)
	e := rollout(t, true).Edges[0]
	if e.Key.Callee != "shop/svc/payments" || len(e.Inversions) == 0 || e.Inversions[0].Verdict != Inversion || e.CallerLeft == nil {
		t.Fatalf("%+v", e)
	}
}

// rollout: checkout calls svc/payments while pay-1 is replaced by pay-2
// halfway through; slow makes pay-1 outlast checkout's 100 ms timeout.
func rollout(t *testing.T, slow bool) *Report {
	t0 := time.Unix(1_800_000_000, 0)
	tl := identity.New()
	pay1 := identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "pay-1", Workload: "Deployment/payments"}
	pay2 := identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "pay-2", Workload: "Deployment/payments"}
	tl.SetPod(&identity.Pod{UID: "u-pay1", Namespace: "shop", Name: "pay-1", Workload: "Deployment/payments", IPs: []string{"10.0.0.2"}})
	tl.SetPod(&identity.Pod{UID: "u-pay2", Namespace: "shop", Name: "pay-2", Workload: "Deployment/payments", IPs: []string{"10.0.0.5"}})
	tl.SetPod(&identity.Pod{UID: "u-co", Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout", IPs: []string{"10.0.0.1"}})
	tl.Assign("10.0.0.2", pay1, t0.Add(-time.Hour))
	tl.Release("10.0.0.2", pay1, t0.Add(150*time.Second))
	tl.Assign("10.0.0.5", pay2, t0.Add(140*time.Second))
	tl.Assign("10.0.0.1", identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout"}, t0.Add(-time.Hour))
	tl.Assign("10.96.0.10", identity.Owner{Kind: identity.KindService, Namespace: "shop", Name: "payments"}, t0.Add(-time.Hour))
	// The watch saw pay-1 in the EndpointSlice, then only pay-2.
	tl.SetServicePorts("shop", "payments", []identity.ServicePort{{Namespace: "shop", Service: "payments", Port: 80, Target: 8080, PodIP: "10.0.0.2"}})
	tl.SetServicePorts("shop", "payments", []identity.ServicePort{{Namespace: "shop", Service: "payments", Port: 80, Target: 8080, PodIP: "10.0.0.5"}})
	var d, cd hist.H
	d[hist.Bucket(15*time.Millisecond)] = 1000
	cd[hist.Bucket(16*time.Millisecond)] = 1000
	lines := []wire.Line{{Type: "header", Node: "n1", Cgroups: []wire.Cgroup{
		{ID: 1, PodUID: "u-co", Container: "c1"}, {ID: 2, PodUID: "u-pay1", Container: "c2"}, {ID: 3, PodUID: "u-pay2", Container: "c3"}}}}
	for p := 0; p < 30; p++ {
		cg := uint64(2)
		if p >= 15 {
			cg = 3
		}
		wall := t0.Add(time.Duration(p+1) * 10 * time.Second)
		l := wire.Line{Type: "delta", Node: "n1", Wall: wall.UnixNano(), Hists: []wire.Hist{
			{CG: cg, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerDone, B: d.ToSparse()},
			{CG: 1, Addr: "10.96.0.10", Port: 80, Kind: wire.HClientDone, B: cd.ToSparse()},
		}}
		if slow && p < 15 {
			// pay-1: 50 of 1050 requests outlast the caller's 100 ms timeout.
			var c, ab hist.H
			c[hist.Bucket(100*time.Millisecond)] = 50
			ab[hist.Bucket(100*time.Millisecond)] = 50
			l.Hists = append(l.Hists, wire.Hist{CG: 2, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerCensored, B: c.ToSparse()},
				wire.Hist{CG: 1, Addr: "10.96.0.10", Port: 80, Kind: wire.HClientAbandon, B: ab.ToSparse()})
			for i := 0; i < 50; i++ {
				l.Events = append(l.Events, wire.Event{Type: wire.EvCallerLeft, Kind: wire.RxRespond, Role: wire.RoleServer, CG: 2,
					Addr: "10.0.0.1", Port: 8080, T: wall.Add(-5 * time.Second).UnixNano(), D: int64(100 * time.Millisecond), R: int64(50 * time.Millisecond)})
			}
		}
		lines = append(lines, l)
	}
	tl.SetPod(&identity.Pod{UID: "u-co", Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout", IPs: []string{"10.0.0.1"}, Containers: map[string]string{"c1": "app"}})
	tl.SetPod(&identity.Pod{UID: "u-pay1", Namespace: "shop", Name: "pay-1", Workload: "Deployment/payments", IPs: []string{"10.0.0.2"}, Containers: map[string]string{"c2": "app"}})
	tl.SetPod(&identity.Pod{UID: "u-pay2", Namespace: "shop", Name: "pay-2", Workload: "Deployment/payments", IPs: []string{"10.0.0.5"}, Containers: map[string]string{"c3": "app"}})
	r := Analyze(lines, tl, DefaultOptions())
	if len(r.Edges) != 1 {
		t.Fatalf("%d edges for one call relation: %+v", len(r.Edges), r.Edges)
	}
	return r
}

// The probe's key cap: checkout's decided completions folded to "other", but
// it has an own "protocol unknown" completion key from a connection adopted
// at the start. It counts as having its own completion key.
