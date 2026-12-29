// SPDX-License-Identifier: GPL-3.0-or-later

//go:build linux && ignore

// loadcheck loads and attaches the probe on the running kernel. CI runs it on
// every kernel of the matrix: go run ./hack/loadcheck.go (as root).
package main

import (
	"fmt"
	"os"
	"time"

	"github.com/shirzady1934/kubectl-deadlines/internal/probe"
)

func main() {
	l, err := probe.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
	defer l.Close()
	fmt.Printf("OK: %+v\n", l.Kernel)
	time.Sleep(300 * time.Millisecond)
}
