// SPDX-License-Identifier: GPL-3.0-or-later

package analysis

import (
	"testing"
	"time"

	"github.com/shirzady1934/kubectl-deadlines/internal/hist"
	"github.com/shirzady1934/kubectl-deadlines/internal/identity"
	"github.com/shirzady1934/kubectl-deadlines/internal/wire"
)

// A checkout → payments edge where checkout times out at 1 s and payments
// keeps working for 3 s on 3% of requests.
func scenario(t0 time.Time) ([]wire.Line, *identity.Timeline) {
	tl := identity.New()
	tl.SetPod(&identity.Pod{UID: "u-co", Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout",
		Containers: map[string]string{"c1": "app"}, IPs: []string{"10.0.0.1"}})
	tl.SetPod(&identity.Pod{UID: "u-pay", Namespace: "shop", Name: "pay-1", Workload: "Deployment/payments",
		Containers: map[string]string{"c2": "app"}, IPs: []string{"10.0.0.2"}})
	tl.Assign("10.0.0.1", identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout"}, t0.Add(-time.Hour))
	tl.Assign("10.0.0.2", identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "pay-1", Workload: "Deployment/payments"}, t0.Add(-time.Hour))
	tl.SetServicePorts("shop", "payments", []identity.ServicePort{{Namespace: "shop", Service: "payments", Port: 80, Target: 8080, PodIP: "10.0.0.2"}})

	var lines []wire.Line
	lines = append(lines, wire.Line{Type: "header", Node: "n1", Cgroups: []wire.Cgroup{{ID: 1, PodUID: "u-co", Container: "c1"}, {ID: 2, PodUID: "u-pay", Container: "c2"}}})
	for p := 0; p < 30; p++ {
		wall := t0.Add(time.Duration(p) * 10 * time.Second)
		var cd, ab, sd, sc hist.H
		cd[hist.Bucket(20*time.Millisecond)] = 970
		ab[hist.Bucket(time.Second)] = 30
		sd[hist.Bucket(15*time.Millisecond)] = 970
		sd[hist.Bucket(3*time.Second)] = 30 // ran to completion after the caller left
		l := wire.Line{Type: "delta", Node: "n1", Wall: wall.UnixNano(), Hists: []wire.Hist{
			{CG: 1, Addr: "10.0.0.2", Port: 8080, Kind: wire.HClientDone, B: cd.ToSparse()},
			{CG: 1, Addr: "10.0.0.2", Port: 8080, Kind: wire.HClientAbandon, B: ab.ToSparse()},
			{CG: 2, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerDone, B: sd.ToSparse()},
		}}
		_ = sc
		for i := 0; i < 30; i++ {
			l.Events = append(l.Events, wire.Event{Type: wire.EvCallerLeft, Kind: wire.RxRespond, Role: wire.RoleServer,
				CG: 2, Addr: "10.0.0.1", Port: 8080, T: wall.UnixNano(), D: int64(time.Second), R: int64(2 * time.Second)})
		}
		lines = append(lines, l)
	}
	return lines, tl
}

func TestFindings(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	lines, tl := scenario(t0)
	r := Analyze(lines, tl, DefaultOptions())
	var e *EdgeReport
	for i := range r.Edges {
		if r.Edges[i].Key.Caller == "shop/Deployment/checkout" && r.Edges[i].Key.Callee == "shop/svc/payments" {
			e = &r.Edges[i]
		}
	}
	if e == nil {
		t.Fatalf("edge not found: %+v", r.Edges)
	}
	if e.Sides != "both" || e.Key.Port != 80 {
		t.Errorf("sides %q port %d", e.Sides, e.Key.Port)
	}
	if len(e.Timeouts) != 1 || time.Duration(e.Timeouts[0].T) < 950*time.Millisecond || time.Duration(e.Timeouts[0].T) > 1050*time.Millisecond {
		t.Fatalf("timeouts %+v", e.Timeouts)
	}
	if e.CallerLeft == nil || e.CallerLeft.Verdict != KeepsWorking {
		t.Fatalf("caller left %+v", e.CallerLeft)
	}
	if len(e.Inversions) != 1 || e.Inversions[0].Verdict != Inversion {
		t.Fatalf("inversion %+v", e.Inversions)
	}
}

func TestNoInversionWhenFast(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	lines, tl := scenario(t0)
	for i := range lines {
		for j := range lines[i].Hists {
			h := &lines[i].Hists[j]
			if h.Kind == wire.HServerDone {
				var sd hist.H
				sd[hist.Bucket(15*time.Millisecond)] = 1000
				h.B = sd.ToSparse()
			}
		}
		lines[i].Events = nil
	}
	r := Analyze(lines, tl, DefaultOptions())
	for _, e := range r.Edges {
		for _, inv := range e.Inversions {
			if inv.Verdict != NoInversion {
				t.Errorf("%s: %+v", e.Key, inv)
			}
		}
	}
}

func TestBudget(t *testing.T) {
	k1 := EdgeKey{"shop/Deployment/web", "shop/svc/checkout", 80}
	k2 := EdgeKey{"shop/Deployment/checkout", "shop/svc/payments", 80}
	edges := map[EdgeKey]*edgeData{k1: {calleeWorkload: "shop/Deployment/checkout"}, k2: {}}
	got := budget([]EdgeKey{k1, k2}, edges, map[EdgeKey][]Mode{
		k1: {{Median: time.Second}}, k2: {{Median: 2 * time.Second}}}, nil)
	if len(got) != 1 || got[0].Verdict != BudgetPossible {
		t.Fatalf("%+v", got)
	}
	got = budget([]EdgeKey{k1, k2}, edges, map[EdgeKey][]Mode{
		k1: {{Median: time.Second}}, k2: {{Median: 1020 * time.Millisecond}}}, nil)
	if len(got) != 1 || got[0].Verdict != BudgetEqual {
		t.Fatalf("%+v", got)
	}
	got = budget([]EdgeKey{k1, k2}, edges, map[EdgeKey][]Mode{
		k1: {{Median: time.Second}}, k2: {{Median: 500 * time.Millisecond}}}, nil)
	if len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}

// Lines lost from the stream: the final totals bring their counts back for
// timeout inference, outside every calm period.
func TestReconcileFromFinal(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	lines, tl := scenario(t0)
	totals := map[[3]any]*hist.H{}
	for _, l := range lines {
		for _, h := range l.Hists {
			k := [3]any{h.CG, h.Addr, h.Kind}
			if totals[k] == nil {
				totals[k] = &hist.H{}
			}
			var d hist.H
			d.FromSparse(h.B)
			totals[k].Add(&d)
		}
	}
	final := wire.Line{Type: "final", Node: "n1", Wall: t0.Add(time.Hour).UnixNano()}
	for k, h := range totals {
		final.Hists = append(final.Hists, wire.Hist{CG: k[0].(uint64), Addr: k[1].(string), Port: 8080, Kind: k[2].(uint8), B: h.ToSparse()})
	}
	// Keep the header and only 3 of the 30 delta lines.
	kept := append([]wire.Line{lines[0]}, lines[1:4]...)
	kept = append(kept, final)
	r := Analyze(kept, tl, DefaultOptions())
	var e *EdgeReport
	for i := range r.Edges {
		if r.Edges[i].Key.Caller == "shop/Deployment/checkout" {
			e = &r.Edges[i]
		}
	}
	if e == nil || e.Abandons != 900 || len(e.Timeouts) != 1 {
		t.Fatalf("edge %+v", e)
	}
	if len(r.Notes) == 0 {
		t.Fatal("no note about recovered counts")
	}
}
