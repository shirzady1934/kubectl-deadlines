// SPDX-License-Identifier: GPL-3.0-or-later

package probe

import (
	"testing"

	"github.com/shirzady1934/kubectl-deadlines/internal/wire"
)

func TestConfigFromEnv(t *testing.T) {
	env := map[string]string{
		EnvSession: "s1", EnvNode: "n1", EnvCountStart: "1000000000", EnvEnd: "2000000000",
		EnvPods:  `{"uid-a":{"ports":[8080,9090]},"uid-b":{"out":true}}`,
		EnvCIDRs: "10.0.0.0/8, fd00::/8",
	}
	c, err := ConfigFromEnv(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Ports["uid-a"]) != 2 || !c.OutOfScope["uid-b"] || len(c.ClusterCIDRs) != 2 {
		t.Fatalf("%+v", c)
	}
	env[EnvEnd] = "500"
	if _, err := ConfigFromEnv(func(k string) string { return env[k] }); err == nil {
		t.Fatal("end before start accepted")
	}
}

func TestParsePath(t *testing.T) {
	cases := []struct{ path, uid, ctr string }{
		{"/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1a2b3c4d_0000_1111_2222_333344445555.slice/cri-containerd-" +
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.scope",
			"1a2b3c4d-0000-1111-2222-333344445555", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{"/kubepods/besteffort/pod1a2b3c4d-0000-1111-2222-333344445555/" +
			"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			"1a2b3c4d-0000-1111-2222-333344445555", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
		{"/kubepods.slice/kubepods-pod1a2b3c4d_0000_1111_2222_333344445555.slice/crio-" +
			"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc.scope",
			"1a2b3c4d-0000-1111-2222-333344445555", "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},
		{"/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-besteffort.slice/kubelet-kubepods-besteffort-pod1a2b3c4d_0000_1111_2222_333344445555.slice/cri-containerd-" +
			"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd.scope",
			"1a2b3c4d-0000-1111-2222-333344445555", "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"},
		{"/kubepods.slice/kubepods-pod1a2b3c4d_0000_1111_2222_333344445555.slice/crio-conmon-" +
			"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee.scope",
			"1a2b3c4d-0000-1111-2222-333344445555", ""},
	}
	for _, c := range cases {
		uid, ctr := parsePath(c.path)
		if uid != c.uid || ctr != c.ctr {
			t.Errorf("%s: got %q %q", c.path, uid, ctr)
		}
	}
}

func TestCovNames(t *testing.T) {
	if wireCovLen != len(wire.CovNames) {
		t.Fatalf("the probe has %d coverage counters, wire.CovNames names %d", wireCovLen, len(wire.CovNames))
	}
}
