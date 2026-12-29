// SPDX-License-Identifier: GPL-3.0-or-later

package analysis

import (
	"testing"
	"time"

	"github.com/shirzady1934/kubectl-deadlines/internal/hist"
	"github.com/shirzady1934/kubectl-deadlines/internal/identity"
	"github.com/shirzady1934/kubectl-deadlines/internal/wire"
)

// Dual-stack Service: the EndpointSlice controller writes one slice per IP
// family, so the same pod (one UID) has a v4 and a v6 mapping of the same
// Service port.
func TestDualStackOneEdge(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	tl := identity.New()
	pay := identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "pay-1", Workload: "Deployment/payments", PodUID: "u-pay"}
	co := identity.Owner{Kind: identity.KindPod, Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout", PodUID: "u-co"}
	tl.SetPod(&identity.Pod{UID: "u-co", Namespace: "shop", Name: "co-1", Workload: "Deployment/checkout", IPs: []string{"10.0.0.1", "fd00::1"}, Containers: map[string]string{"c1": "app"}})
	tl.SetPod(&identity.Pod{UID: "u-pay", Namespace: "shop", Name: "pay-1", Workload: "Deployment/payments", IPs: []string{"10.0.0.2", "fd00::2"}, Containers: map[string]string{"c2": "app"}})
	tl.Assign("10.0.0.2", pay, t0.Add(-time.Hour))
	tl.Assign("fd00::2", pay, t0.Add(-time.Hour))
	tl.Assign("10.0.0.1", co, t0.Add(-time.Hour))
	tl.Assign("fd00::1", co, t0.Add(-time.Hour))
	tl.Assign("10.96.0.20", identity.Owner{Kind: identity.KindService, Namespace: "shop", Name: "payments"}, t0.Add(-time.Hour))
	tl.SetServicePorts("shop", "payments", []identity.ServicePort{
		{Namespace: "shop", Service: "payments", Port: 80, Target: 8080, PodIP: "10.0.0.2", PodUID: "u-pay"},
		{Namespace: "shop", Service: "payments", Port: 80, Target: 8080, PodIP: "fd00::2", PodUID: "u-pay"},
	})
	var d, cd hist.H
	d[hist.Bucket(15*time.Millisecond)] = 1000
	cd[hist.Bucket(16*time.Millisecond)] = 1000
	lines := []wire.Line{{Type: "header", Node: "n1", Cgroups: []wire.Cgroup{{ID: 1, PodUID: "u-co", Container: "c1"}, {ID: 2, PodUID: "u-pay", Container: "c2"}}}}
	for p := 0; p < 30; p++ {
		wall := t0.Add(time.Duration(p+1) * 10 * time.Second)
		lines = append(lines, wire.Line{Type: "delta", Node: "n1", Wall: wall.UnixNano(), Hists: []wire.Hist{
			{CG: 2, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerDone, B: d.ToSparse()},
			{CG: 1, Addr: "10.96.0.20", Port: 80, Kind: wire.HClientDone, B: cd.ToSparse()},
		}})
	}
	r := Analyze(lines, tl, DefaultOptions())
	for _, e := range r.Edges {
		t.Logf("%s %s notes=%v", e.Key, e.Sides, e.Notes)
	}
	if len(r.Edges) != 1 {
		t.Fatalf("%d edges for one call relation", len(r.Edges))
	}
}
