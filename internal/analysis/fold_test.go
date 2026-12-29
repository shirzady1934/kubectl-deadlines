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

func twoCallerTimeline(t0 time.Time) *identity.Timeline {
	tl := onePodTimeline(t0)
	tl.SetPod(&identity.Pod{UID: "u-co", Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout",
		Containers: map[string]string{"c1": "app"}, IPs: []string{"10.0.0.1"}})
	tl.Assign("10.0.0.1", identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout"}, t0.Add(-time.Hour))
	tl.Assign("10.0.0.3", identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "b-1", Workload: "Job/batch"}, t0.Add(-time.Hour))
	return tl
}

// foldLines: a caller with 0.3% caller-left at its 1 s timeout against a
// 15 ms callee; srv is the peer of the callee's completion keys ("other"
// when the probe's per-kind key cap folded them). As the probe does, only the
// completion kind folds (it fills first): the caller keeps its own censored
// and reaction keys.
func foldLines(t0 time.Time, srv string) []wire.Line {
	var c, d, ab, cd, rx hist.H
	rx[hist.Bucket(100*time.Microsecond)] = 3
	c[hist.Bucket(time.Second)] = 3
	d[hist.Bucket(15*time.Millisecond)] = 997
	ab[hist.Bucket(time.Second)] = 3
	cd[hist.Bucket(20*time.Millisecond)] = 997
	lines := []wire.Line{{Type: "header", Node: "n1", Cgroups: []wire.Cgroup{{ID: 1, PodUID: "u-co", Container: "c1"}, {ID: 2, PodUID: "u-pay", Container: "c2"}}}}
	for p := 0; p < 30; p++ {
		wall := t0.Add(time.Duration(p+1) * 10 * time.Second)
		l := wire.Line{Type: "delta", Node: "n1", Wall: wall.UnixNano(), Hists: []wire.Hist{
			{CG: 2, Addr: srv, Port: 8080, Kind: wire.HServerDone, B: d.ToSparse()},
			// a connection open since before the probe: an unknown-protocol
			// completion key of the caller's own, which shares the cap
			{CG: 2, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerDone, Unknown: true, B: d.ToSparse()},
			{CG: 2, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerCensored, B: c.ToSparse()},
			{CG: 2, Addr: "10.0.0.1", Port: 8080, Kind: wire.HTimeToStop, B: rx.ToSparse()},
			{CG: 1, Addr: "10.0.0.2", Port: 8080, Kind: wire.HClientDone, B: cd.ToSparse()},
			{CG: 1, Addr: "10.0.0.2", Port: 8080, Kind: wire.HClientAbandon, B: ab.ToSparse()},
		}}
		for i := 0; i < 3; i++ {
			l.Events = append(l.Events, wire.Event{Type: wire.EvCallerLeft, Kind: wire.RxStop, Role: wire.RoleServer,
				CG: 2, Addr: "10.0.0.1", Port: 8080, T: wall.Add(-5 * time.Second).UnixNano(), D: int64(time.Second), R: int64(100 * time.Microsecond)})
		}
		lines = append(lines, l)
	}
	return lines
}

func callerInversion(t *testing.T, r *Report) InversionFinding {
	t.Helper()
	for _, e := range r.Edges {
		if e.Key.Caller == "shop/Deployment/checkout" && len(e.Inversions) == 1 {
			return e.Inversions[0]
		}
	}
	t.Fatalf("no caller inversion verdict: %+v", r.Edges)
	return InversionFinding{}
}

// A caller whose keys the key cap folded into "other peers" is judged on the
// pooled estimate, labelled so: 0.3%, not 100% from censorings alone.
func TestFoldedCallerPooled(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	unfolded := callerInversion(t, Analyze(foldLines(t0, "10.0.0.1"), twoCallerTimeline(t0), DefaultOptions()))
	folded := callerInversion(t, Analyze(foldLines(t0, otherAddr), twoCallerTimeline(t0), DefaultOptions()))
	if unfolded.Verdict != NoInversion || unfolded.Surv > 0.005 {
		t.Fatalf("unfolded %+v", unfolded)
	}
	if folded.Verdict != NoInversion || folded.Surv > 0.005 || !strings.Contains(folded.Pooled, "key cap") {
		t.Fatalf("folded %+v", folded)
	}
}

// A caller whose timeout is below the callee's latency leaves on every
// request: its share is 100%, not pooled with the other callers' (nothing
// was merged).
func TestAllLeftCallerShareNotPooled(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	tl := twoCallerTimeline(t0)
	var d, c hist.H
	d[hist.Bucket(200*time.Millisecond)] = 970
	c[hist.Bucket(50*time.Millisecond)] = 30
	lines := []wire.Line{{Type: "header", Node: "n1", Cgroups: []wire.Cgroup{{ID: 2, PodUID: "u-pay", Container: "c2"}}}}
	for p := 0; p < 30; p++ {
		wall := t0.Add(time.Duration(p+1) * 10 * time.Second)
		l := wire.Line{Type: "delta", Node: "n1", Wall: wall.UnixNano(), Hists: []wire.Hist{
			{CG: 2, Addr: "10.0.0.3", Port: 8080, Kind: wire.HServerDone, B: d.ToSparse()},
			{CG: 2, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerCensored, B: c.ToSparse()},
		}}
		for i := 0; i < 30; i++ {
			l.Events = append(l.Events, wire.Event{Type: wire.EvCallerLeft, Kind: wire.RxRespond, Role: wire.RoleServer,
				CG: 2, Addr: "10.0.0.1", Port: 8080, T: wall.Add(-5 * time.Second).UnixNano(), D: int64(50 * time.Millisecond), R: int64(150 * time.Millisecond)})
		}
		lines = append(lines, l)
	}
	r := Analyze(lines, tl, DefaultOptions())
	for _, e := range r.Edges {
		if e.Key.Caller == "shop/Deployment/checkout" {
			if e.CallerLeft == nil || e.CallerLeft.Share != 1 || e.CallerLeft.Sampled != "" {
				t.Fatalf("%+v", e.CallerLeft)
			}
			return
		}
	}
	t.Fatalf("edges %+v", r.Edges)
}

// One line lost with no byte budget at work: what the final totals add back
// goes to the callers it belongs to, not to a "merged by the byte budget"
// edge.
func TestLostLineNoFakeMergedEdge(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	tl := twoCallerTimeline(t0)
	var d hist.H
	d[hist.Bucket(15*time.Millisecond)] = 100
	lines := []wire.Line{{Type: "header", Node: "n1", Cgroups: []wire.Cgroup{{ID: 2, PodUID: "u-pay", Container: "c2"}}}}
	var total1, total3 hist.H
	for p := 0; p < 10; p++ {
		l := wire.Line{Type: "delta", Node: "n1", Wall: t0.Add(time.Duration(p+1) * 10 * time.Second).UnixNano(), Hists: []wire.Hist{
			{CG: 2, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerDone, B: d.ToSparse()},
			{CG: 2, Addr: "10.0.0.3", Port: 8080, Kind: wire.HServerDone, B: d.ToSparse()},
		}}
		total1.Add(&d)
		total3.Add(&d)
		if p != 4 { // line 5 is lost from the stream
			lines = append(lines, l)
		}
	}
	lines = append(lines, wire.Line{Type: "final", Node: "n1", Wall: t0.Add(2 * time.Minute).UnixNano(), Hists: []wire.Hist{
		{CG: 2, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerDone, B: total1.ToSparse()},
		{CG: 2, Addr: "10.0.0.3", Port: 8080, Kind: wire.HServerDone, B: total3.ToSparse()},
	}})
	r := Analyze(lines, tl, DefaultOptions())
	for _, e := range r.Edges {
		if e.Key.Caller == mergedCallers {
			t.Fatalf("fake merged edge %+v", e)
		}
		if e.Requests != 1000 {
			t.Errorf("%s: %d requests, want 1000", e.Key, e.Requests)
		}
	}
}

// The reaction histograms the probe sends with every settled caller-left
// create no edge of their own (here under the address's later owner).
func TestReactionKeysNoPhantomEdge(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	tl := onePodTimeline(t0)
	co := identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout"}
	tl.Assign("10.0.0.1", co, t0.Add(-time.Hour))
	tl.Release("10.0.0.1", co, t0.Add(20*time.Second))
	tl.Assign("10.0.0.1", identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "batch-1", Workload: "Job/batch"}, t0.Add(25*time.Second))
	var c, rx hist.H
	c[hist.Bucket(time.Second)] = 1
	rx[hist.Bucket(30*time.Second)] = 1
	lines := []wire.Line{
		{Type: "header", Node: "n1", Cgroups: []wire.Cgroup{{ID: 2, PodUID: "u-pay", Container: "c2"}}},
		{Type: "delta", Node: "n1", Wall: t0.Add(40 * time.Second).UnixNano(),
			Hists: []wire.Hist{
				{CG: 2, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerCensored, B: c.ToSparse()},
				{CG: 2, Addr: "10.0.0.1", Port: 8080, Kind: wire.HTimeToRespond, B: rx.ToSparse()},
			},
			Events: []wire.Event{{Type: wire.EvCallerLeft, Kind: wire.RxRespond, Role: wire.RoleServer, CG: 2,
				Addr: "10.0.0.1", Port: 8080, T: t0.Add(5 * time.Second).UnixNano(), D: int64(time.Second), R: int64(30 * time.Second)}}},
	}
	r := Analyze(lines, tl, DefaultOptions())
	if len(r.Edges) != 1 || r.Edges[0].Key.Caller != "shop/Deployment/checkout" {
		t.Fatalf("edges %+v", r.Edges)
	}
}

// One merged line out of 30 leaves the caller's own share (100%: its timeout
// is below the callee's latency) unpooled.
func TestAllLeftShareWithOneMergedLine(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	tl := twoCallerTimeline(t0)
	var d, c hist.H
	d[hist.Bucket(200*time.Millisecond)] = 970
	c[hist.Bucket(50*time.Millisecond)] = 30
	lines := []wire.Line{{Type: "header", Node: "n1", Cgroups: []wire.Cgroup{{ID: 2, PodUID: "u-pay", Container: "c2"}}}}
	for p := 0; p < 30; p++ {
		wall := t0.Add(time.Duration(p+1) * 10 * time.Second)
		hs := []wire.Hist{
			{CG: 2, Addr: "10.0.0.3", Port: 8080, Kind: wire.HServerDone, B: d.ToSparse()},
			{CG: 2, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerCensored, B: c.ToSparse()},
		}
		if p == 15 {
			hs = []wire.Hist{
				{CG: 2, Addr: wire.MergedAddr, Port: 8080, Kind: wire.HServerDone, B: d.ToSparse()},
				{CG: 2, Addr: wire.MergedAddr, Port: 8080, Kind: wire.HServerCensored, B: c.ToSparse()},
			}
		}
		l := wire.Line{Type: "delta", Node: "n1", Wall: wall.UnixNano(), Hists: hs}
		for i := 0; i < 30; i++ {
			l.Events = append(l.Events, wire.Event{Type: wire.EvCallerLeft, Kind: wire.RxRespond, Role: wire.RoleServer,
				CG: 2, Addr: "10.0.0.1", Port: 8080, T: wall.Add(-5 * time.Second).UnixNano(), D: int64(50 * time.Millisecond), R: int64(150 * time.Millisecond)})
		}
		lines = append(lines, l)
	}
	r := Analyze(lines, tl, DefaultOptions())
	for _, e := range r.Edges {
		if e.Key.Caller == "shop/Deployment/checkout" {
			if e.CallerLeft == nil || e.CallerLeft.Share != 1 || e.CallerLeft.Sampled != "" {
				t.Fatalf("%+v", e.CallerLeft)
			}
			return
		}
	}
	t.Fatalf("edges %+v", r.Edges)
}

// Istio's IPv6 passthrough source ::6 marks the proxy → app hop too.
func TestSidecarHopIPv6(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	tl := onePodTimeline(t0)
	p, _ := tl.Pod("u-pay")
	p.Sidecar = "istio-proxy"
	tl.Assign("10.0.0.1", identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout"}, t0.Add(-time.Hour))
	var done hist.H
	done[hist.Bucket(10*time.Millisecond)] = 100
	l := wire.Line{Type: "delta", Node: "n1", Wall: t0.Add(10 * time.Second).UnixNano(),
		Hists: []wire.Hist{{CG: 3, Addr: "10.0.0.1", Port: 15006, Kind: wire.HServerDone, B: done.ToSparse()}}}
	for i := 0; i < 20; i++ {
		ts := t0.Add(5 * time.Second).UnixNano()
		l.Events = append(l.Events,
			wire.Event{Type: wire.EvCallerLeft, Kind: wire.RxStop, Role: wire.RoleServer, CG: 3, Addr: "10.0.0.1", Port: 15006, T: ts, D: int64(time.Second), R: int64(100 * time.Microsecond)},
			wire.Event{Type: wire.EvCallerLeft, Kind: wire.RxRespond, Role: wire.RoleServer, CG: 2, Addr: "::6", Port: 8080, T: ts, D: int64(time.Second), R: int64(2 * time.Second)})
	}
	lines := []wire.Line{{Type: "header", Node: "n1", Cgroups: []wire.Cgroup{{ID: 2, PodUID: "u-pay", Container: "c2"}, {ID: 3, PodUID: "u-pay", Container: "c3"}}}, l}
	r := Analyze(lines, tl, DefaultOptions())
	if len(r.Edges) != 1 || r.Edges[0].CallerLeft == nil || r.Edges[0].CallerLeft.Verdict != KeepsWorking {
		t.Fatalf("%+v", r.Edges)
	}
}
