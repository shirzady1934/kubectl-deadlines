// SPDX-License-Identifier: GPL-3.0-or-later

package analysis

import (
	"bufio"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/shirzady1934/kubectl-deadlines/internal/identity"
	"github.com/shirzady1934/kubectl-deadlines/internal/wire"
)

// testdata/e2elite.ndjson is real probe output from hack/e2elite: 200 fast
// requests, then 40 whose client gives up at 100 ms while the handler works
// for 300 ms, then 10 whose handler closes the connection after 30 ms.
// Caller (10.123.0.1) and callee (10.123.0.2) share one cgroup;
// the timeline names them as two workloads.
func TestE2ELiteOutput(t *testing.T) {
	f, err := os.Open("testdata/e2elite.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var lines []wire.Line
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var l wire.Line
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, l)
	}
	const uid = "11111111-2222-3333-4444-555555555555"
	tl := identity.New()
	tl.SetPod(&identity.Pod{UID: uid, Namespace: "e2e", Name: "both", Workload: "Deployment/server",
		Containers: map[string]string{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": "app"},
		// No pod IPs: one cgroup holds both ends here, so naming 10.123.0.2 as
		// its own address would make the client key a same-pod hop.
	})
	t0 := time.Unix(0, lines[0].Wall).Add(-time.Hour)
	tl.Assign("10.123.0.1", identity.Owner{Kind: identity.KindPod, Namespace: "e2e", Name: "client-1", Workload: "Deployment/client"}, t0)
	tl.Assign("10.123.0.2", identity.Owner{Kind: identity.KindPod, Namespace: "e2e", Name: "both", Workload: "Deployment/server"}, t0)

	r := Analyze(lines, tl, DefaultOptions())
	var client, server *EdgeReport
	for i := range r.Edges {
		e := &r.Edges[i]
		switch e.Key.Caller {
		case "e2e/Deployment/server": // the client sockets of the shared cgroup
			client = e
		case "e2e/Deployment/client":
			server = e
		}
	}
	if client == nil || server == nil {
		t.Fatalf("edges: %+v", r.Edges)
	}
	// The 10 connections the callee closed are failures, not abandonments.
	if client.Abandons != 40 || len(client.Timeouts) != 1 || client.Failures["peer closed"] != 10 {
		t.Fatalf("client view: %+v", client)
	}
	if T := time.Duration(client.Timeouts[0].T); T < 95*time.Millisecond || T > 105*time.Millisecond {
		t.Errorf("inferred timeout %v, want 100ms ± 5%%", T)
	}
	lf := server.CallerLeft
	if lf == nil || lf.N != 40 || lf.Verdict != KeepsWorking {
		t.Fatalf("caller left: %+v", lf)
	}
	if m := time.Duration(lf.Median); m < 180*time.Millisecond || m > 220*time.Millisecond {
		t.Errorf("first reaction median %v, want ≈ 200ms", m)
	}
	if len(server.Inversions) != 1 || server.Inversions[0].Verdict != Inversion {
		t.Errorf("inversion: %+v", server.Inversions)
	}
	t.Logf("coverage: %v", r.Coverage)
}
