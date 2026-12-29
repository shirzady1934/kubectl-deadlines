// SPDX-License-Identifier: GPL-3.0-or-later

package main

import "testing"

func TestNewerThan(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"v0.2.0", "v0.1.0", true},
		{"v0.10.0", "v0.9.9", true},
		{"v1.0.0", "v0.99.99", true},
		{"v0.1.0", "v0.1.0", false},
		{"v0.1.0", "v0.2.0", false},
		{"v0.2.0-rc.1", "v0.1.0", true},
		{"dev", "v0.1.0", false},
		{"v0.1.0", "dev", false},
		{"current", "v0.1.0", false},
	} {
		if got := newerThan(c.a, c.b); got != c.want {
			t.Errorf("newerThan(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}
