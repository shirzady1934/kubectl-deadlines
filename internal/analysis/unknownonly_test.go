// SPDX-License-Identifier: GPL-3.0-or-later

package analysis

import (
	"strings"
	"testing"
	"time"

	"github.com/shirzady1934/kubectl-deadlines/internal/hist"
	"github.com/shirzady1934/kubectl-deadlines/internal/wire"
)

// An edge seen only on connections of unknown protocol (a long-lived gRPC
// connection adopted at the probe's start) has nothing measured: its note
// must say so, not quote the longest completed request of an empty
// histogram.
func TestUnknownOnlyEdgeNote(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	_, tl := scenario(t0)
	lines := []wire.Line{{Type: "header", Node: "n1", Cgroups: []wire.Cgroup{{ID: 1, PodUID: "u-co", Container: "c1"},
		{ID: 2, PodUID: "u-pay", Container: "c2"}}}}
	for p := 0; p < 10; p++ {
		var d hist.H
		d[hist.Bucket(40*time.Millisecond)] = 50
		lines = append(lines, wire.Line{Type: "delta", Node: "n1", Wall: t0.Add(time.Duration(p) * 10 * time.Second).UnixNano(),
			Hists: []wire.Hist{
				{CG: 1, Addr: "10.0.0.2", Port: 8080, Kind: wire.HClientDone, Unknown: true, B: d.ToSparse()},
				{CG: 2, Addr: "10.0.0.1", Port: 8080, Kind: wire.HServerDone, Unknown: true, B: d.ToSparse()},
			}})
	}
	r := Analyze(lines, tl, DefaultOptions())
	found := false
	for _, e := range r.Edges {
		if e.Key.Caller != "shop/Deployment/checkout" || e.Key.Callee != "shop/svc/payments" {
			continue
		}
		found = true
		if e.Requests != 0 || e.UnknownShare != 1 {
			t.Errorf("requests %d, unknown share %v: want 0 and 1", e.Requests, e.UnknownShare)
		}
		if strings.Contains(e.TimeoutNote, "longest completed request") || !strings.Contains(e.TimeoutNote, "protocol unknown") {
			t.Errorf("note %q: want the protocol-unknown note", e.TimeoutNote)
		}
	}
	if !found {
		t.Fatalf("edge missing: %+v", r.Edges)
	}
}
