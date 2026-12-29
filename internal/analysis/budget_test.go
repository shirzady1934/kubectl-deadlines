// SPDX-License-Identifier: GPL-3.0-or-later

package analysis

import (
	"strings"
	"testing"
	"time"

	"github.com/shirzady1934/kubectl-deadlines/internal/hist"
	"github.com/shirzady1934/kubectl-deadlines/internal/identity"
	"github.com/shirzady1934/kubectl-deadlines/internal/wire"
)

func hasNote(e EdgeReport, sub string) bool {
	for _, n := range e.Notes {
		if strings.Contains(n, sub) {
			return true
		}
	}
	return false
}

// The stream carries a caller-left record and its H_SERVER_CENSORED count;
// with the caller's IP reused in between they name different owners. The
// request is counted once, on the owner at t_left.
func TestIPReuseRecordAndHistogram(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	tl := onePodTimeline(t0)
	co := identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout"}
	other := identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "batch-1", Workload: "Job/batch"}
	tl.Assign("10.0.0.1", co, t0.Add(-time.Hour))
	tl.Release("10.0.0.1", co, t0.Add(20*time.Second))
	tl.Assign("10.0.0.1", other, t0.Add(25*time.Second))
	var c hist.H
	c[hist.Bucket(time.Second)] = 1
	lines := []wire.Line{
		{Type: "header", Node: "n1", Cgroups: []wire.Cgroup{{ID: 2, PodUID: "u-pay", Container: "c2"}}},
		{Type: "delta", Node: "n1", Wall: t0.Add(40 * time.Second).UnixNano(),
			Hists: []wire.Hist{{CG: 2, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerCensored, B: c.ToSparse()}},
			Events: []wire.Event{{Type: wire.EvCallerLeft, Kind: wire.RxRespond, Role: wire.RoleServer, CG: 2,
				Addr: "10.0.0.1", Port: 8080, T: t0.Add(5 * time.Second).UnixNano(), D: int64(time.Second), R: int64(30 * time.Second)}}},
	}
	r := Analyze(lines, tl, DefaultOptions())
	if len(r.Edges) != 1 || r.Edges[0].Key.Caller != "shop/Deployment/checkout" {
		t.Fatalf("edges %+v", r.Edges)
	}
	if lf := r.Edges[0].CallerLeft; lf == nil || lf.N != 1 || hasNote(r.Edges[0], "partial") {
		t.Fatalf("caller left %+v notes %v", lf, r.Edges[0].Notes)
	}
}

// mergedStorm: 30 periods of 970 completions and 30 caller-left at 1 s, with
// the server keys merged by the byte budget (step 2).
func mergedStorm(t0 time.Time, withClient bool) ([]wire.Line, *identity.Timeline) {
	tl := onePodTimeline(t0)
	tl.SetPod(&identity.Pod{UID: "u-co", Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout",
		Containers: map[string]string{"c1": "app"}, IPs: []string{"10.0.0.1"}})
	tl.Assign("10.0.0.1", identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout"}, t0.Add(-time.Hour))
	var c, d, ab, cd hist.H
	c[hist.Bucket(time.Second)] = 30
	d[hist.Bucket(15*time.Millisecond)] = 970
	ab[hist.Bucket(time.Second)] = 30
	cd[hist.Bucket(20*time.Millisecond)] = 970
	lines := []wire.Line{{Type: "header", Node: "n1", Cgroups: []wire.Cgroup{{ID: 1, PodUID: "u-co", Container: "c1"}, {ID: 2, PodUID: "u-pay", Container: "c2"}}}}
	for p := 0; p < 30; p++ {
		wall := t0.Add(time.Duration(p+1) * 10 * time.Second)
		l := wire.Line{Type: "delta", Node: "n1", Wall: wall.UnixNano(), Hists: []wire.Hist{
			{CG: 2, Addr: wire.MergedAddr, Port: 8080, Kind: wire.HServerDone, B: d.ToSparse()},
			{CG: 2, Addr: wire.MergedAddr, Port: 8080, Kind: wire.HServerCensored, B: c.ToSparse()},
		}}
		if withClient {
			l.Hists = append(l.Hists,
				wire.Hist{CG: 1, Addr: "10.0.0.2", Port: 8080, Kind: wire.HClientDone, B: cd.ToSparse()},
				wire.Hist{CG: 1, Addr: "10.0.0.2", Port: 8080, Kind: wire.HClientAbandon, B: ab.ToSparse()})
		}
		for i := 0; i < 30; i++ {
			l.Events = append(l.Events, wire.Event{Type: wire.EvCallerLeft, Kind: wire.RxStop, Role: wire.RoleServer,
				CG: 2, Addr: "10.0.0.1", Port: 8080, T: wall.Add(-5 * time.Second).UnixNano(), D: int64(time.Second), R: int64(100 * time.Microsecond)})
		}
		lines = append(lines, l)
	}
	return lines, tl
}

// Under the merge step the records go with the merged histograms: nothing is
// counted twice, and the share is the true 3%.
func TestMergedBudgetCountsOnce(t *testing.T) {
	lines, tl := mergedStorm(time.Unix(1_800_000_000, 0), false)
	r := Analyze(lines, tl, DefaultOptions())
	if len(r.Edges) != 1 || r.Edges[0].Key.Caller != mergedCallers {
		t.Fatalf("edges %+v", r.Edges)
	}
	lf := r.Edges[0].CallerLeft
	if lf == nil || lf.N != 900 || lf.Share < 0.029 || lf.Share > 0.031 || hasNote(r.Edges[0], "partial") {
		t.Fatalf("caller left %+v notes %v", lf, r.Edges[0].Notes)
	}
}

// Under the merge step the caller's edge is judged on the merged estimate,
// labelled pooled. 3% of requests run to the caller's 1 s timeout, so
// Surv(t*) is 3% (not 100%, as when censorings lost their completions).
func TestMergedBudgetPooledEstimate(t *testing.T) {
	lines, tl := mergedStorm(time.Unix(1_800_000_000, 0), true)
	r := Analyze(lines, tl, DefaultOptions())
	for _, e := range r.Edges {
		if e.Key.Caller != "shop/Deployment/checkout" {
			continue
		}
		if len(e.Inversions) != 1 || !strings.Contains(e.Inversions[0].Pooled, "pooled over callers") ||
			e.Inversions[0].Surv < 0.025 || e.Inversions[0].Surv > 0.035 {
			t.Fatalf("%+v", e.Inversions)
		}
		return
	}
	t.Fatalf("no caller edge: %+v", r.Edges)
}

// Budget step 1: histogram lines every 30 s, records every 10 s. Records
// share their interval's period with its completions, so the estimate is the
// true 3%, not the 100% of periods holding censorings only.
func TestSlowStepEstimate(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	tl := onePodTimeline(t0)
	tl.SetPod(&identity.Pod{UID: "u-co", Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout",
		Containers: map[string]string{"c1": "app"}, IPs: []string{"10.0.0.1"}})
	tl.Assign("10.0.0.1", identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout"}, t0.Add(-time.Hour))
	var c, d, ab, cd hist.H
	c[hist.Bucket(time.Second)] = 90
	d[hist.Bucket(15*time.Millisecond)] = 2910
	ab[hist.Bucket(time.Second)] = 90
	cd[hist.Bucket(20*time.Millisecond)] = 2910
	lines := []wire.Line{{Type: "header", Node: "n1", Cgroups: []wire.Cgroup{{ID: 1, PodUID: "u-co", Container: "c1"}, {ID: 2, PodUID: "u-pay", Container: "c2"}}}}
	for p := 1; p <= 60; p++ {
		wall := t0.Add(time.Duration(p) * 10 * time.Second)
		l := wire.Line{Type: "delta", Node: "n1", Wall: wall.UnixNano()}
		if p%3 == 0 {
			l.Hists = []wire.Hist{
				{CG: 1, Addr: "10.0.0.2", Port: 8080, Kind: wire.HClientDone, B: cd.ToSparse()},
				{CG: 1, Addr: "10.0.0.2", Port: 8080, Kind: wire.HClientAbandon, B: ab.ToSparse()},
				{CG: 2, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerDone, B: d.ToSparse()},
				{CG: 2, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerCensored, B: c.ToSparse()},
			}
		}
		for i := 0; i < 30; i++ {
			l.Events = append(l.Events, wire.Event{Type: wire.EvCallerLeft, Kind: wire.RxStop, Role: wire.RoleServer,
				CG: 2, Addr: "10.0.0.1", Port: 8080, T: wall.Add(-time.Second).UnixNano(), D: int64(time.Second), R: int64(100 * time.Microsecond)})
		}
		lines = append(lines, l)
	}
	r := Analyze(lines, tl, DefaultOptions())
	found := false
	for _, e := range r.Edges {
		for _, inv := range e.Inversions {
			found = true
			if inv.Surv < 0.025 || inv.Surv > 0.035 || inv.CalmShare < 0.9 {
				t.Fatalf("%s: %+v", e.Key, inv)
			}
		}
	}
	if !found {
		t.Fatal("no inversion verdict at all")
	}
}

// The Istio proxy's upstream socket to its own application (local
// 127.0.0.6, peer the pod's own IP) is no call: no self-edge, no budget pair.
func TestSidecarNoSelfEdge(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	tl := onePodTimeline(t0)
	p, _ := tl.Pod("u-pay")
	p.Sidecar = "istio-proxy"
	tl.Assign("10.0.0.1", identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout"}, t0.Add(-time.Hour))
	var d, ab, cd hist.H
	d[hist.Bucket(15*time.Millisecond)] = 970
	ab[hist.Bucket(time.Second)] = 30
	cd[hist.Bucket(15*time.Millisecond)] = 970
	lines := []wire.Line{{Type: "header", Node: "n1", Cgroups: []wire.Cgroup{{ID: 2, PodUID: "u-pay", Container: "c2"}, {ID: 3, PodUID: "u-pay", Container: "c3"}}}}
	for i := 1; i <= 30; i++ {
		lines = append(lines, wire.Line{Type: "delta", Node: "n1", Wall: t0.Add(time.Duration(i) * 10 * time.Second).UnixNano(), Hists: []wire.Hist{
			{CG: 3, Addr: "10.0.0.1", Port: 15006, Kind: wire.HServerDone, B: d.ToSparse()},
			{CG: 3, Addr: "10.0.0.2", Port: 8080, Kind: wire.HClientDone, B: cd.ToSparse()},
			{CG: 3, Addr: "10.0.0.2", Port: 8080, Kind: wire.HClientAbandon, B: ab.ToSparse()},
		}})
	}
	r := Analyze(lines, tl, DefaultOptions())
	for _, e := range r.Edges {
		if e.Key.Caller == "shop/Deployment/payments" {
			t.Fatalf("self-edge %s", e.Key)
		}
	}
	if len(r.Budget) != 0 {
		t.Fatalf("budget %+v", r.Budget)
	}
}

// --port names the application's container port; a sidecar pod's inbound
// data on 15006 still counts.
func TestPortFilterKeepsSidecarInbound(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	tl := onePodTimeline(t0)
	p, _ := tl.Pod("u-pay")
	p.Sidecar = "istio-proxy"
	tl.Assign("10.0.0.1", identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout"}, t0.Add(-time.Hour))
	var d hist.H
	d[hist.Bucket(15*time.Millisecond)] = 970
	lines := []wire.Line{
		{Type: "header", Node: "n1", Cgroups: []wire.Cgroup{{ID: 3, PodUID: "u-pay", Container: "c3"}}},
		{Type: "delta", Node: "n1", Wall: t0.UnixNano(), Hists: []wire.Hist{{CG: 3, Addr: "10.0.0.1", Port: 15006, Kind: wire.HServerDone, B: d.ToSparse()}}},
	}
	opt := DefaultOptions()
	opt.Ports = []uint16{8080}
	r := Analyze(lines, tl, opt)
	if len(r.Edges) != 1 || r.Edges[0].Key.Callee != "shop/svc/payments" || r.Edges[0].Requests != 970 {
		t.Fatalf("edges %+v", r.Edges)
	}
}
