// SPDX-License-Identifier: GPL-3.0-or-later

//go:build linux

package probe

import (
	"net/netip"
	"testing"
)

// Peers outside the cluster are folded to "external", but Istio's hop
// sources (127.0.0.6, ::6) are kept: the CLI recognises the hop by them.
func TestFoldKeepsHopPeers(t *testing.T) {
	r := &runner{cfg: Config{ClusterCIDRs: []netip.Prefix{netip.MustParsePrefix("10.244.0.0/16"), netip.MustParsePrefix("fd00::/48")}}}
	cases := map[string]string{"127.0.0.6": "127.0.0.6", "::6": "::6", "10.244.1.5": "10.244.1.5", "8.8.8.8": "external"}
	for in, want := range cases {
		a := netip.MustParseAddr(in)
		if got := r.fold(netip.AddrFrom16(a.As16()).As16()); got != want {
			t.Errorf("fold(%s) = %s, want %s", in, got, want)
		}
	}
}
