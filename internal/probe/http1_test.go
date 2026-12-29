// SPDX-License-Identifier: GPL-3.0-or-later

package probe

import (
	"os/exec"
	"path/filepath"
	"testing"
)

// TestHTTP1Line compiles bpf/http1_test.c, the request-line and status-line
// checks of adopted connections, with the host's C compiler and runs it.
// Building the probe needs clang already, so a missing compiler fails the test.
func TestHTTP1Line(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		if cc, err = exec.LookPath("clang"); err != nil {
			t.Fatalf("no C compiler (cc or clang): %v", err)
		}
	}
	bin := filepath.Join(t.TempDir(), "http1_test")
	if out, err := exec.Command(cc, "-O2", "-Wall", "-Werror", "-o", bin, "../../bpf/http1_test.c").CombinedOutput(); err != nil {
		t.Fatalf("cc: %v\n%s", err, out)
	}
	if out, err := exec.Command(bin).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
