// SPDX-License-Identifier: GPL-3.0-or-later

package analysis

import (
	"testing"
	"time"

	"github.com/shirzady1934/kubectl-deadlines/internal/hist"
	"github.com/shirzady1934/kubectl-deadlines/internal/identity"
	"github.com/shirzady1934/kubectl-deadlines/internal/wire"
)

// web → proxy → payments: web times out at 300 ms. The proxy closes its
// upstream connection `lag` after web leaves it, at upstream age `upAge`.
func propagationScenario(lag, upAge time.Duration) ([]wire.Line, *identity.Timeline) {
	t0 := time.Unix(1_800_000_000, 0)
	tl := identity.New()
	for _, p := range []struct{ uid, name, wl, ip, cg string }{
		{"u-web", "web-1", "Deployment/web", "10.0.0.1", "c1"},
		{"u-px", "proxy-1", "Deployment/proxy", "10.0.0.2", "c2"},
		{"u-pay", "pay-1", "Deployment/payments", "10.0.0.3", "c3"},
	} {
		tl.SetPod(&identity.Pod{UID: p.uid, Namespace: "shop", Name: p.name, Workload: p.wl,
			Containers: map[string]string{p.cg: "app"}, IPs: []string{p.ip}})
		tl.Assign(p.ip, identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: p.name, Workload: p.wl}, t0.Add(-time.Hour))
	}
	tl.SetServicePorts("shop", "proxy", []identity.ServicePort{{Namespace: "shop", Service: "proxy", Port: 80, Target: 8080, PodIP: "10.0.0.2"}})
	tl.SetServicePorts("shop", "payments", []identity.ServicePort{{Namespace: "shop", Service: "payments", Port: 80, Target: 8080, PodIP: "10.0.0.3"}})
	lines := []wire.Line{{Type: "header", Node: "n1", Cgroups: []wire.Cgroup{
		{ID: 1, PodUID: "u-web", Container: "c1"}, {ID: 2, PodUID: "u-px", Container: "c2"}, {ID: 3, PodUID: "u-pay", Container: "c3"}}}}
	for p := 0; p < 30; p++ {
		wall := t0.Add(time.Duration(p) * 10 * time.Second)
		var done, ab, upAb hist.H
		done[hist.Bucket(100*time.Millisecond)] = 970
		ab[hist.Bucket(300*time.Millisecond)] = 30
		upAb[hist.Bucket(upAge)] = 30
		l := wire.Line{Type: "delta", Node: "n1", Wall: wall.UnixNano(), Hists: []wire.Hist{
			{CG: 1, Addr: "10.0.0.2", Port: 8080, Kind: wire.HClientDone, B: done.ToSparse()},
			{CG: 1, Addr: "10.0.0.2", Port: 8080, Kind: wire.HClientAbandon, B: ab.ToSparse()},
			{CG: 2, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerDone, B: done.ToSparse()},
			{CG: 2, Addr: "10.0.0.3", Port: 8080, Kind: wire.HClientDone, B: done.ToSparse()},
			{CG: 2, Addr: "10.0.0.3", Port: 8080, Kind: wire.HClientAbandon, B: upAb.ToSparse()},
			{CG: 3, Addr: "10.0.0.2", Port: 8080, Kind: wire.HServerDone, B: done.ToSparse()},
		}}
		for i := 0; i < 30; i++ {
			left := wall.Add(-time.Duration(i) * 300 * time.Millisecond)
			l.Events = append(l.Events,
				wire.Event{Type: wire.EvCallerLeft, Kind: wire.RxStop, Role: wire.RoleServer, CG: 2, Addr: "10.0.0.1", Port: 8080,
					T: left.UnixNano(), D: int64(300 * time.Millisecond), R: int64(time.Millisecond)},
				wire.Event{Type: wire.EvClientAbandon, Role: wire.RoleClient, CG: 2, Addr: "10.0.0.3", Port: 8080,
					T: left.Add(lag).UnixNano(), D: int64(upAge)})
		}
		lines = append(lines, l)
	}
	return lines, tl
}

func edgeOf(r *Report, caller, callee string) *EdgeReport {
	for i := range r.Edges {
		if r.Edges[i].Key.Caller == caller && r.Edges[i].Key.Callee == callee {
			return &r.Edges[i]
		}
	}
	return nil
}

// A proxy that closes its upstream call when its caller leaves (nginx with
// proxy_ignore_client_abort off, a Go handler passing r.Context() on) has no
// upstream timeout: its abandonments are its caller's timeout. They must
// not be read as a budget violation or judged as an inversion of the
// upstream call.
func TestPropagatedCancellation(t *testing.T) {
	lines, tl := propagationScenario(300*time.Microsecond, 300*time.Millisecond)
	r := Analyze(lines, tl, DefaultOptions())
	up := edgeOf(r, "shop/Deployment/proxy", "shop/svc/payments")
	if up == nil {
		t.Fatalf("no proxy → payments edge: %+v", r.Edges)
	}
	if up.Propagated < 0.99 || len(up.Timeouts) == 0 {
		t.Fatalf("propagated share %v, timeouts %+v: want 1 and the observed mode", up.Propagated, up.Timeouts)
	}
	if len(up.Inversions) != 1 || up.Inversions[0].Verdict != NotEvaluable {
		t.Errorf("inversion %+v: want not evaluable", up.Inversions)
	}
	if len(r.Budget) != 0 {
		t.Errorf("budget %+v: want none", r.Budget)
	}
	if in := edgeOf(r, "shop/Deployment/web", "shop/svc/proxy"); in == nil || in.Propagated != 0 {
		t.Errorf("web → proxy %+v: want an edge with nothing propagated", in)
	}
}

// The same chain where the proxy's own 450 ms timeout fires 150 ms after
// web left: a real budget violation.
func TestOwnTimeoutIsNotPropagation(t *testing.T) {
	lines, tl := propagationScenario(150*time.Millisecond, 450*time.Millisecond)
	r := Analyze(lines, tl, DefaultOptions())
	up := edgeOf(r, "shop/Deployment/proxy", "shop/svc/payments")
	if up == nil || up.Propagated != 0 {
		t.Fatalf("proxy → payments %+v: want nothing propagated", up)
	}
	if len(r.Budget) != 1 || r.Budget[0].Verdict != BudgetPossible {
		t.Errorf("budget %+v: want one possible violation", r.Budget)
	}
}

// In a sidecar pod the app's own abandonment also shows as a caller leaving
// the sidecar's outbound listener, from the pod's own address, at the same
// moment. That is no caller of the pod: web's timeout is its own.
func TestSamePodCallerLeftIsNotPropagation(t *testing.T) {
	lines, tl := propagationScenario(150*time.Millisecond, 450*time.Millisecond)
	for i := range lines {
		l := &lines[i]
		if l.Type != "delta" {
			continue
		}
		for j := 0; j < 30; j++ {
			at := time.Unix(0, l.Wall).Add(-time.Duration(j) * 300 * time.Millisecond)
			l.Events = append(l.Events,
				wire.Event{Type: wire.EvCallerLeft, Kind: wire.RxStop, Role: wire.RoleServer, CG: 1, Addr: "10.0.0.1",
					Port: 15001, T: at.Add(-200 * time.Microsecond).UnixNano(), D: int64(300 * time.Millisecond)},
				wire.Event{Type: wire.EvClientAbandon, Role: wire.RoleClient, CG: 1, Addr: "10.0.0.2", Port: 8080,
					T: at.UnixNano(), D: int64(300 * time.Millisecond)})
		}
	}
	r := Analyze(lines, tl, DefaultOptions())
	web := edgeOf(r, "shop/Deployment/web", "shop/svc/proxy")
	if web == nil || web.Propagated != 0 || len(web.Timeouts) == 0 {
		t.Fatalf("web → proxy %+v: want its own timeout, nothing propagated", web)
	}
	if len(r.Budget) != 1 || r.Budget[0].Verdict != BudgetPossible {
		t.Errorf("budget %+v: want the proxy's own 450 ms timeout reported", r.Budget)
	}
}
