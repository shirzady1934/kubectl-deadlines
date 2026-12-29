// SPDX-License-Identifier: GPL-3.0-or-later

package analysis

import (
	"testing"
	"time"

	"github.com/shirzady1934/kubectl-deadlines/internal/hist"
	"github.com/shirzady1934/kubectl-deadlines/internal/identity"
	"github.com/shirzady1934/kubectl-deadlines/internal/wire"
)

// Budget at the merge step for the whole session, one line dropped (step 3)
// in the middle; the probe's final summary carries per-peer totals.
func droppedUnderMerge(t *testing.T, withFinal bool) EdgeReport {
	t0 := time.Unix(1_800_000_000, 0)
	lines, tl := mergedStorm(t0, true)
	var totDone, totCens, totCD, totAb hist.H
	for i := range lines {
		l := &lines[i]
		if l.Type != "delta" {
			continue
		}
		for _, h := range l.Hists {
			var d hist.H
			d.FromSparse(h.B)
			switch h.Kind {
			case wire.HServerDone:
				totDone.Add(&d)
			case wire.HServerCensored:
				totCens.Add(&d)
			case wire.HClientDone:
				totCD.Add(&d)
			case wire.HClientAbandon:
				totAb.Add(&d)
			}
		}
		l.Budget = &wire.Budget{Step: 2}
		if i == 11 {
			l.Hists = nil
			l.Budget = &wire.Budget{Step: 3, Dropped: true}
		}
	}
	if withFinal {
		lines = append(lines, wire.Line{Type: "final", Node: "n1", Wall: t0.Add(310 * time.Second).UnixNano(), Hists: []wire.Hist{
			{CG: 2, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerDone, B: totDone.ToSparse()},
			{CG: 2, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerCensored, B: totCens.ToSparse()},
			{CG: 1, Addr: "10.0.0.2", Port: 8080, Kind: wire.HClientDone, B: totCD.ToSparse()},
			{CG: 1, Addr: "10.0.0.2", Port: 8080, Kind: wire.HClientAbandon, B: totAb.ToSparse()},
		}})
	}
	r := Analyze(lines, tl, DefaultOptions())
	for _, e := range r.Edges {
		if e.Key.Caller == "shop/Deployment/checkout" {
			return e
		}
	}
	t.Fatalf("no caller edge: %+v", r.Edges)
	return EdgeReport{}
}

// A dropped line under the merge step: its records go to the merged
// estimate, so the caller is judged on the pooled 3%.
func TestDroppedLineUnderMerge(t *testing.T) {
	for _, withFinal := range []bool{false, true} {
		e := droppedUnderMerge(t, withFinal)
		if len(e.Inversions) != 1 || e.Inversions[0].Verdict != Inversion || e.Inversions[0].Surv < 0.02 {
			t.Errorf("final=%v: want the pooled 3%% inversion, got %+v", withFinal, e.Inversions)
		}
		if e.CallerLeft != nil && e.CallerLeft.Share > 0.05 {
			t.Errorf("final=%v: caller-left share %.2f", withFinal, e.CallerLeft.Share)
		}
	}
}

// Key cap folded the caller's completions, and the ring buffer lost one
// caller-left record per line.
func TestFoldedCallerLostRecords(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	lines := foldLines(t0, otherAddr)
	for i := range lines {
		if len(lines[i].Events) > 0 {
			lines[i].Events = lines[i].Events[1:]
		}
	}
	r := Analyze(lines, twoCallerTimeline(t0), DefaultOptions())
	inv := callerInversion(t, r)
	if inv.Verdict != NoInversion {
		t.Errorf("want the pooled no inversion, got %+v", inv)
	}
}

// Key cap folded the caller's completions, and one delta line was lost from
// the log stream; the final summary has the totals.
func TestFoldedCallerLostLine(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	lines := foldLines(t0, otherAddr)
	tot := map[[3]any]*hist.H{}
	var order [][3]any
	for _, l := range lines[1:] {
		for _, h := range l.Hists {
			k := [3]any{h.CG, h.Addr, [2]any{h.Kind, h.Unknown}}
			if tot[k] == nil {
				tot[k] = &hist.H{}
				order = append(order, k)
			}
			var d hist.H
			d.FromSparse(h.B)
			tot[k].Add(&d)
		}
	}
	var fin []wire.Hist
	for _, k := range order {
		ku := k[2].([2]any)
		fin = append(fin, wire.Hist{CG: k[0].(uint64), Addr: k[1].(string), Port: 8080, Kind: ku[0].(uint8), Unknown: ku[1].(bool), B: tot[k].ToSparse()})
	}
	lines = append(lines[:10], lines[11:]...) // one delta line lost
	lines = append(lines, wire.Line{Type: "final", Node: "n1", Wall: t0.Add(305 * time.Second).UnixNano(), Hists: fin})
	r := Analyze(lines, twoCallerTimeline(t0), DefaultOptions())
	if inv := callerInversion(t, r); inv.Verdict != NoInversion {
		t.Errorf("want the pooled no inversion, got %+v", inv)
	}
}

// pay-1 (svc payments) leaves at 150 s; its IP goes to ord-1 (svc orders,
// same target port 8080) at 160 s. checkout calls orders' VIP from then on.
func TestIPReuseAcrossServicesOneEdge(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	tl := identity.New()
	pay1 := identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "pay-1", Workload: "Deployment/payments"}
	ord1 := identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "ord-1", Workload: "Deployment/orders"}
	co := identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout"}
	tl.SetPod(&identity.Pod{UID: "u-co", Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout", IPs: []string{"10.0.0.1"}, Containers: map[string]string{"c1": "app"}})
	tl.SetPod(&identity.Pod{UID: "u-ord1", Namespace: "shop", Name: "ord-1", Workload: "Deployment/orders", IPs: []string{"10.0.0.2"}, Containers: map[string]string{"c3": "app"}})
	tl.Assign("10.0.0.2", pay1, t0.Add(-time.Hour))
	tl.Release("10.0.0.2", pay1, t0.Add(150*time.Second))
	tl.Assign("10.0.0.2", ord1, t0.Add(160*time.Second))
	tl.Assign("10.0.0.1", co, t0.Add(-time.Hour))
	tl.Assign("10.96.0.20", identity.Owner{Kind: identity.KindService, Namespace: "shop", Name: "orders"}, t0.Add(-time.Hour))
	tl.SetServicePorts("shop", "payments", []identity.ServicePort{{Namespace: "shop", Service: "payments", Port: 80, Target: 8080, PodIP: "10.0.0.2", PodUID: "u-pay1"}})
	tl.SetServicePorts("shop", "payments", nil)
	tl.SetServicePorts("shop", "orders", []identity.ServicePort{{Namespace: "shop", Service: "orders", Port: 80, Target: 8080, PodIP: "10.0.0.2", PodUID: "u-ord1"}})
	var d, cd hist.H
	d[hist.Bucket(15*time.Millisecond)] = 1000
	cd[hist.Bucket(16*time.Millisecond)] = 1000
	lines := []wire.Line{{Type: "header", Node: "n1", Cgroups: []wire.Cgroup{{ID: 1, PodUID: "u-co", Container: "c1"}, {ID: 3, PodUID: "u-ord1", Container: "c3"}}}}
	for p := 16; p < 30; p++ {
		wall := t0.Add(time.Duration(p+1) * 10 * time.Second)
		lines = append(lines, wire.Line{Type: "delta", Node: "n1", Wall: wall.UnixNano(), Hists: []wire.Hist{
			{CG: 3, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerDone, B: d.ToSparse()},
			{CG: 1, Addr: "10.96.0.20", Port: 80, Kind: wire.HClientDone, B: cd.ToSparse()},
		}})
	}
	r := Analyze(lines, tl, DefaultOptions())
	if len(r.Edges) != 1 {
		t.Fatalf("%d edges for one call relation: %+v", len(r.Edges), r.Edges)
	}
}
