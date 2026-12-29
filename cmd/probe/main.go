// SPDX-License-Identifier: GPL-3.0-or-later

//go:build linux

// Command probe runs on one node: it loads the eBPF program, observes the
// node's pods until the end time (or SIGTERM), and writes NDJSON to stdout.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/shirzady1934/kubectl-deadlines/internal/probe"
)

func main() {
	cfg, err := probe.ConfigFromEnv(os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "probe:", err)
		os.Exit(2)
	}
	cfg.Out = os.Stdout
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := probe.Run(ctx, cfg); err != nil {
		fmt.Fprintln(os.Stderr, "probe:", err)
		os.Exit(1)
	}
}
