// SPDX-License-Identifier: GPL-3.0-or-later

// Package bpfobj embeds the compiled probe program and its generated Go
// types. Regenerate with `go generate ./internal/bpfobj` (needs clang).
package bpfobj

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -target bpfel -no-strip -cflags "-O2 -g -mcpu=v3 -Wall -Werror -I../../bpf -I../../bpf/include" -type event -type hist_key -type hist -type skst -type run_cfg -type cov -type listen_key Probe ../../bpf/probe.bpf.c
