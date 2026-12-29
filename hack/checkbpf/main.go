// SPDX-License-Identifier: GPL-3.0-or-later

// Command checkbpf fails when the probe object calls a helper that kernel
// lockdown (confidentiality) refuses: bpf_probe_read (4),
// bpf_probe_read_kernel (113) or bpf_probe_read_kernel_str (115).
package main

import (
	"fmt"
	"os"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

func main() {
	spec, err := ebpf.LoadCollectionSpec(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	bad := map[asm.BuiltinFunc]bool{asm.FnProbeRead: true, asm.FnProbeReadKernel: true, asm.FnProbeReadKernelStr: true}
	n, calls := 0, 0
	for name, p := range spec.Programs {
		for _, ins := range p.Instructions {
			if !ins.IsBuiltinCall() {
				continue
			}
			calls++
			if bad[asm.BuiltinFunc(ins.Constant)] {
				fmt.Printf("%s: calls %v\n", name, asm.BuiltinFunc(ins.Constant))
				n++
			}
		}
	}
	if calls == 0 {
		fmt.Fprintln(os.Stderr, "no helper calls found: wrong object?")
		os.Exit(2)
	}
	if n > 0 {
		os.Exit(1)
	}
	fmt.Printf("check-bpf: ok (%d programs, %d helper calls, none refused under lockdown)\n", len(spec.Programs), calls)
}
