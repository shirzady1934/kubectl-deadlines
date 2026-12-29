// SPDX-License-Identifier: GPL-3.0-or-later

//go:build linux

package probe

import (
	"errors"
	"fmt"
	"sort"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"

	"github.com/shirzady1934/kubectl-deadlines/internal/bpfobj"
)

// Kernel describes what the loader found in the kernel's BTF.
type Kernel struct {
	RecvmsgArgs  int  // 4, 5 or 6 arguments of tcp_recvmsg
	HasFastopen  bool // tcp_fastopen_add_skb attachable
	HasSendpages bool // do_tcp_sendpages (before 6.5); not hooked in v1, reported only
}

// Loaded is the probe in the kernel.
type Loaded struct {
	Coll   *ebpf.Collection
	Kernel Kernel
	links  []link.Link
	Iter   *ebpf.Program
}

var recvPrograms = map[int][2]string{
	4: {"on_recvmsg4_entry", "on_recvmsg4_exit"},
	5: {"on_recvmsg5_entry", "on_recvmsg5_exit"},
	6: {"on_recvmsg6_entry", "on_recvmsg6_exit"},
}

// Inspect reads the facts the program depends on from the kernel BTF.
func Inspect(kspec *btf.Spec) (Kernel, error) {
	var k Kernel
	var fn *btf.Func
	for _, name := range []string{"tcp_rcv_established", "tcp_rcv_state_process", "tcp_sendmsg_locked",
		"tcp_close", "tcp_v4_destroy_sock", "tcp_recvmsg"} {
		if err := kspec.TypeByName(name, &fn); err != nil {
			return k, fmt.Errorf("kernel BTF has no function %s: %w", name, err)
		}
	}
	if err := kspec.TypeByName("tcp_recvmsg", &fn); err != nil {
		return k, err
	}
	proto, ok := fn.Type.(*btf.FuncProto)
	if !ok {
		return k, errors.New("tcp_recvmsg has no prototype in BTF")
	}
	k.RecvmsgArgs = len(proto.Params)
	if _, ok := recvPrograms[k.RecvmsgArgs]; !ok {
		return k, fmt.Errorf("tcp_recvmsg has %d arguments; supported: 4, 5, 6", k.RecvmsgArgs)
	}
	k.HasFastopen = kspec.TypeByName("tcp_fastopen_add_skb", &fn) == nil
	k.HasSendpages = kspec.TypeByName("do_tcp_sendpages", &fn) == nil
	return k, nil
}

// Load loads the probe and attaches every program. logLevel is the verifier
// log's level on every load: ebpf.LogLevelStats puts each program's statistics
// in its VerifierLog; 0 keeps the log for a rejection only.
func Load(logLevel ebpf.LogLevel) (*Loaded, error) {
	kspec, err := btf.LoadKernelSpec()
	if err != nil {
		return nil, fmt.Errorf("load kernel BTF: %w", err)
	}
	k, err := Inspect(kspec)
	if err != nil {
		return nil, err
	}
	spec, err := bpfobj.LoadProbe()
	if err != nil {
		return nil, err
	}
	keep := recvPrograms[k.RecvmsgArgs]
	for n, pair := range recvPrograms {
		if n != k.RecvmsgArgs {
			delete(spec.Programs, pair[0])
			delete(spec.Programs, pair[1])
		}
	}
	if !k.HasFastopen {
		delete(spec.Programs, "on_fastopen_add_skb")
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{KernelTypes: kspec, LogLevel: logLevel, LogSizeStart: 1 << 22},
	})
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			// err names the program; ve's %+v is the verifier log's tail.
			return nil, fmt.Errorf("verifier rejected the probe: %v\n%+v", err, ve)
		}
		return nil, fmt.Errorf("load probe: %w", err)
	}
	l := &Loaded{Coll: coll, Kernel: k, Iter: coll.Programs["end_walk"]}
	// fexit/tcp_recvmsg is attached before its fentry and detached after it,
	// so every saved buffer pointer has its exit.
	order := []string{keep[1], keep[0]}
	var rest []string
	for name := range coll.Programs {
		if name != keep[0] && name != keep[1] && name != "end_walk" {
			rest = append(rest, name)
		}
	}
	sort.Strings(rest)
	order = append(order, rest...)
	for _, name := range order {
		lk, err := link.AttachTracing(link.TracingOptions{Program: coll.Programs[name]})
		if err != nil {
			l.Close()
			if errors.Is(err, syscall.E2BIG) {
				// The kernel caps the fentry/fexit programs on one function
				// (BPF_MAX_TRAMP_LINKS, 38 on x86-64); other eBPF tools on the
				// node count too.
				return nil, fmt.Errorf("attach %s: %w: the kernel's trampoline for this function is full "+
					"(too many fentry/fexit programs attached to it by other tools; list them with bpftool prog show)", name, err)
			}
			return nil, fmt.Errorf("attach %s: %w", name, err)
		}
		l.links = append(l.links, lk)
	}
	return l, nil
}

// Detach closes the links in reverse attach order.
func (l *Loaded) Detach() {
	for i := len(l.links) - 1; i >= 0; i-- {
		_ = l.links[i].Close()
	}
	l.links = nil
}

// Close detaches and releases the collection.
func (l *Loaded) Close() {
	l.Detach()
	if l.Coll != nil {
		l.Coll.Close()
	}
}
