// SPDX-License-Identifier: GPL-3.0-or-later

//go:build linux && ignore

// loadcheck loads and attaches the probe on the running kernel and prints the
// verifier's statistics per program; it fails when a program used more than
// 80% of the verifier's instruction limit, before a kernel change rejects it.
// ci.yml runs it on the x86-64 kernels of the matrix; by hand: go run
// ./hack/loadcheck.go (as root).
package main

import (
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/cilium/ebpf"

	"github.com/shirzady1934/kubectl-deadlines/internal/probe"
)

// insnLimit is the verifier's limit on processed instructions per program
// (BPF_COMPLEXITY_LIMIT_INSNS).
const insnLimit = 1_000_000

func main() {
	// -iovec on|off: whether this kernel must load the probe with ITER_IOVEC
	// peeks, so a load that falls back without them for another reason fails.
	iovec := flag.String("iovec", "on", "on or off: whether ITER_IOVEC peeks must load")
	flag.Parse()
	l, err := probe.Load(ebpf.LogLevelStats)
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			// Again with the per-instruction log, whose end shows the rejected
			// instruction and the register states that led to it.
			l2, err2 := probe.Load(ebpf.LogLevelBranch | ebpf.LogLevelStats)
			if l2 != nil {
				l2.Close()
			}
			if errors.As(err2, &ve) {
				log := ve.Log
				if len(log) > 120 {
					log = log[len(log)-120:]
				}
				fmt.Fprintln(os.Stderr, strings.Join(log, "\n"))
			}
		}
		os.Exit(1)
	}
	defer l.Close()
	bad := false
	for _, name := range slices.Sorted(maps.Keys(l.Coll.Programs)) {
		// "processed N insns (limit 1000000) max_states_per_insn ..."
		for _, line := range strings.Split(l.Coll.Programs[name].VerifierLog, "\n") {
			var n int
			if _, err := fmt.Sscanf(line, "processed %d insns", &n); err != nil {
				continue
			}
			fmt.Printf("%-24s %s\n", name, line)
			if n > insnLimit*8/10 {
				fmt.Fprintf(os.Stderr, "FAIL: %s processed %d instructions, over 80%% of %d\n", name, n, insnLimit)
				bad = true
			}
		}
	}
	got := "off"
	if l.Kernel.PeekIovec {
		got = "on"
	}
	if got != *iovec {
		fmt.Fprintf(os.Stderr, "FAIL: iovec peeks %s, want %s (%s)\n", got, *iovec, l.Kernel.IovecRefused)
		bad = true
	}
	if bad {
		os.Exit(1)
	}
	fmt.Printf("OK: %+v\n", l.Kernel)
	time.Sleep(300 * time.Millisecond)
}
