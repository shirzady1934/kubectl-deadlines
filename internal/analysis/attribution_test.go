// SPDX-License-Identifier: GPL-3.0-or-later

package analysis

import (
	"testing"
	"time"

	"github.com/shirzady1934/kubectl-deadlines/internal/hist"
	"github.com/shirzady1934/kubectl-deadlines/internal/identity"
	"github.com/shirzady1934/kubectl-deadlines/internal/wire"
)

func onePodTimeline(t0 time.Time) *identity.Timeline {
	tl := identity.New()
	tl.SetPod(&identity.Pod{UID: "u-pay", Namespace: "shop", Name: "pay-1", Workload: "Deployment/payments",
		Containers: map[string]string{"c2": "app", "c3": "istio-proxy"}, IPs: []string{"10.0.0.2"}})
	tl.Assign("10.0.0.2", identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "pay-1", Workload: "Deployment/payments"}, t0.Add(-time.Hour))
	tl.SetServicePorts("shop", "payments", []identity.ServicePort{{Namespace: "shop", Service: "payments", Port: 80, Target: 8080, PodIP: "10.0.0.2"}})
	return tl
}

// A caller-left record is attributed to the address owner at t_left, not at
// the line that carried it: here the caller's IP was reused in between.
func TestCallerLeftAttributedAtTLeft(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	tl := onePodTimeline(t0)
	co := identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout"}
	other := identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "batch-1", Workload: "Job/batch"}
	tl.Assign("10.0.0.1", co, t0.Add(-time.Hour))
	tl.Release("10.0.0.1", co, t0.Add(20*time.Second))
	tl.Assign("10.0.0.1", other, t0.Add(25*time.Second))
	lines := []wire.Line{
		{Type: "header", Node: "n1", Cgroups: []wire.Cgroup{{ID: 2, PodUID: "u-pay", Container: "c2"}}},
		// Settled and sent at t0+40s; the caller left at t0+5s.
		{Type: "delta", Node: "n1", Wall: t0.Add(40 * time.Second).UnixNano(), Events: []wire.Event{{
			Type: wire.EvCallerLeft, Kind: wire.RxRespond, Role: wire.RoleServer, CG: 2, Addr: "10.0.0.1", Port: 8080,
			T: t0.Add(5 * time.Second).UnixNano(), D: int64(time.Second), R: int64(30 * time.Second)}}},
	}
	r := Analyze(lines, tl, DefaultOptions())
	for _, e := range r.Edges {
		if e.Key.Caller == "shop/Job/batch" {
			t.Fatalf("attributed to the address's later owner: %+v", e.Key)
		}
	}
	if len(r.Edges) != 1 || r.Edges[0].Key.Caller != "shop/Deployment/checkout" || r.Edges[0].Key.Callee != "shop/svc/payments" {
		t.Fatalf("edges %+v", r.Edges)
	}
}

// In a sidecar pod the reaction is judged on the proxy → app hop: the proxy
// resets upstream at once, the application keeps working.
func TestSidecarJudgedOnHop(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	tl := onePodTimeline(t0)
	p, _ := tl.Pod("u-pay")
	p.Sidecar = "istio-proxy"
	tl.Assign("10.0.0.1", identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout"}, t0.Add(-time.Hour))
	l := wire.Line{Type: "delta", Node: "n1", Wall: t0.Add(10 * time.Second).UnixNano()}
	var done hist.H
	done[hist.Bucket(10*time.Millisecond)] = 100
	// The proxy's inbound socket (REDIRECT mode, port 15006).
	l.Hists = []wire.Hist{{CG: 3, Addr: "10.0.0.1", Port: 15006, Kind: wire.HServerDone, B: done.ToSparse()}}
	for i := 0; i < 20; i++ {
		ts := t0.Add(5 * time.Second).UnixNano()
		l.Events = append(l.Events,
			wire.Event{Type: wire.EvCallerLeft, Kind: wire.RxStop, Role: wire.RoleServer, CG: 3, Addr: "10.0.0.1", Port: 15006, T: ts, D: int64(time.Second), R: int64(100 * time.Microsecond)},
			wire.Event{Type: wire.EvCallerLeft, Kind: wire.RxRespond, Role: wire.RoleServer, CG: 2, Addr: "127.0.0.6", Port: 8080, T: ts, D: int64(time.Second), R: int64(2 * time.Second)})
	}
	lines := []wire.Line{{Type: "header", Node: "n1", Cgroups: []wire.Cgroup{{ID: 2, PodUID: "u-pay", Container: "c2"}, {ID: 3, PodUID: "u-pay", Container: "c3"}}}, l}
	r := Analyze(lines, tl, DefaultOptions())
	if len(r.Edges) != 1 {
		t.Fatalf("edges %+v", r.Edges)
	}
	e := r.Edges[0]
	if e.Key.Callee != "shop/svc/payments" || e.Key.Port != 80 {
		t.Fatalf("15006 not attributed to the single Service port: %+v", e.Key)
	}
	if e.CallerLeft == nil || e.CallerLeft.Verdict != KeepsWorking || e.CallerLeft.N != 20 {
		t.Fatalf("caller left %+v", e.CallerLeft)
	}
}

// Events of sockets whose protocol was never decided as measured count
// toward coverage only.
func TestUnknownEventsLeftOut(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	tl := onePodTimeline(t0)
	tl.Assign("10.0.0.1", identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout"}, t0.Add(-time.Hour))
	lines := []wire.Line{
		{Type: "header", Node: "n1", Cgroups: []wire.Cgroup{{ID: 2, PodUID: "u-pay", Container: "c2"}}},
		{Type: "delta", Node: "n1", Wall: t0.UnixNano(), Events: []wire.Event{{Type: wire.EvCallerLeft, Unknown: true,
			CG: 2, Addr: "10.0.0.1", Port: 8080, T: t0.UnixNano(), D: int64(time.Second), R: int64(time.Second)}}},
	}
	if r := Analyze(lines, tl, DefaultOptions()); len(r.Edges) != 0 {
		t.Fatalf("edges %+v", r.Edges)
	}
}

// A caller the callee sees only through SNAT cannot be judged.
func TestSNATCallerNotEvaluable(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	tl := onePodTimeline(t0)
	tl.Assign("10.0.0.1", identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout"}, t0.Add(-time.Hour))
	tl.Assign("192.168.0.10", identity.Owner{Kind: identity.KindNode, Name: "node-a"}, t0.Add(-time.Hour))
	tl.SetPod(&identity.Pod{UID: "u-co", Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout",
		Containers: map[string]string{"c1": "app"}, IPs: []string{"10.0.0.1"}})
	var ab, done hist.H
	ab[hist.Bucket(time.Second)] = 50
	done[hist.Bucket(20*time.Millisecond)] = 500
	lines := []wire.Line{
		{Type: "header", Node: "n1", Cgroups: []wire.Cgroup{{ID: 1, PodUID: "u-co", Container: "c1"}, {ID: 2, PodUID: "u-pay", Container: "c2"}}},
		{Type: "delta", Node: "n1", Wall: t0.UnixNano(), Hists: []wire.Hist{
			{CG: 1, Addr: "10.0.0.2", Port: 8080, Kind: wire.HClientAbandon, B: ab.ToSparse()},
			{CG: 2, Addr: "192.168.0.10", Port: 8080, Kind: wire.HServerDone, B: done.ToSparse()},
		}},
	}
	r := Analyze(lines, tl, DefaultOptions())
	for _, e := range r.Edges {
		if e.Key.Caller == "shop/Deployment/checkout" {
			if len(e.Inversions) != 1 || e.Inversions[0].Verdict != NotEvaluable {
				t.Fatalf("%+v", e.Inversions)
			}
			if r.Tested != 0 {
				t.Fatalf("a not-evaluable verdict counted as a test: %d", r.Tested)
			}
			return
		}
	}
	t.Fatalf("caller edge missing: %+v", r.Edges)
}
