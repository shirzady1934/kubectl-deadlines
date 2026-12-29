// SPDX-License-Identifier: GPL-3.0-or-later

// Package wire defines the NDJSON lines the probe writes to its stdout and
// the CLI reads through pods/log, and the shared enums of bpf/probe.bpf.c.
package wire

import (
	"encoding/json"
	"fmt"
	"net/netip"

	"github.com/shirzady1934/kubectl-deadlines/internal/hist"
)

// Schema is the wire schema major version; the CLI refuses another.
const Schema = 1

// MaxLine is the longest line, newline included (CRI-O splits at 8 KiB).
const MaxLine = 8191

// Histogram kinds, the same as enum hist_kind in the probe.
const (
	HServerDone     = 0
	HClientDone     = 1
	HClientAbandon  = 2
	HServerCensored = 3
	HTimeToStop     = 4
	HTimeToRespond  = 5
)

// Event types, the same as enum event_type in the probe.
const (
	EvClientAbandon = 1
	EvClientFailure = 2
	EvCallerLeft    = 3
	EvOpenLeft      = 4
	EvOpenInflight  = 5
)

// Failure kinds and reactions.
const (
	FailReset   = 1
	FailPeerFIN = 2
	FailConnect = 3

	RxRespond = 1
	RxStop    = 2
)

// Roles.
const (
	RoleServer = 1
	RoleClient = 2
)

// Coverage counter names, in the order of enum cov_idx in the probe.
var CovNames = []string{
	"sockets_server", "sockets_client", "adopted", "untracked", "ignored", "same_pod_hop",
	"proto_plain", "proto_tls", "not_covered_h2", "not_covered_h2_selection_encrypted",
	"not_covered_h2_selection_not_seen", "not_covered_mesh", "proto_unknown", "greetings",
	"goodbye_closes", "half_closes", "requests", "abandonments", "failures", "caller_left",
	"histogram_overflow", "ring_buffer_drops", "gather_full", "tls_skipped_exchanges",
	"tls_single_request", "first_exchange_undecided", "peek_failures",
	"not_covered_tls_alpn_not_parsed", "adopted_http1",
}

// MergedAddr is the peer of server histograms the probe's byte budget merged
// over callers.
const MergedAddr = "merged"

// Line is one NDJSON line. Type is "header", "delta" or "final".
type Line struct {
	Type    string `json:"type"`
	Schema  int    `json:"schema,omitempty"`
	Session string `json:"session,omitempty"`
	Node    string `json:"node,omitempty"`
	Seq     uint64 `json:"seq"`
	Part    int    `json:"part"`
	Parts   int    `json:"parts"`
	// Wall is the node's wall-clock time of the line, ns since the epoch.
	Wall int64 `json:"wall"`
	// Since is the wall time of the previous histogram snapshot, on a line
	// that took one (0: none before it).
	Since int64 `json:"since,omitempty"`
	// Header fields.
	Kernel      string `json:"kernel,omitempty"`
	RecvmsgArgs int    `json:"recvmsg_args,omitempty"`
	// NoIovecPeeks: this kernel's verifier rejected ITER_IOVEC peeks (its
	// first line), so sockets using iovec sends and reads stay "unknown"
	// (docs/design.md).
	NoIovecPeeks string   `json:"no_iovec_peeks,omitempty"`
	AttachWall   int64    `json:"attach_wall,omitempty"`
	TickNote     string   `json:"note,omitempty"`
	Error        string   `json:"error,omitempty"`
	Cgroups      []Cgroup `json:"cgroups,omitempty"`
	Hists        []Hist   `json:"hists,omitempty"`
	Events       []Event  `json:"events,omitempty"`
	Cov          []Cov    `json:"cov,omitempty"`
	// Budget is set once the byte budget has acted (docs/design.md).
	Budget *Budget `json:"budget,omitempty"`
	// Final fields.
	Ended bool `json:"ended,omitempty"`
}

// Budget reports what the per-node byte budget has given up so far.
type Budget struct {
	Step          int    `json:"step"` // 1: 30 s histogram period, 2: server histograms merged per port, 3: dropped
	DroppedHists  uint64 `json:"dropped_hists,omitempty"`
	SampledEvents uint64 `json:"events_not_sent,omitempty"`
	Dropped       bool   `json:"dropped,omitempty"` // this line's histograms were dropped
}

// Cgroup maps a cgroup id to the pod and container it belongs to.
type Cgroup struct {
	ID        uint64 `json:"id"`
	PodUID    string `json:"pod"`
	Container string `json:"ctr,omitempty"`
}

// Hist is the delta of one histogram key in a period.
type Hist struct {
	CG      uint64      `json:"cg"`
	Addr    string      `json:"addr"`
	Port    uint16      `json:"port"`
	Kind    uint8       `json:"kind"`
	Unknown bool        `json:"unk,omitempty"`
	B       hist.Sparse `json:"b"`
}

// Event is a probe event with wall-clock times.
type Event struct {
	Type    uint8  `json:"type"`
	Kind    uint8  `json:"kind,omitempty"`
	Role    uint8  `json:"role"`
	Unknown bool   `json:"unk,omitempty"`
	CG      uint64 `json:"cg"`
	Addr    string `json:"addr"`
	Port    uint16 `json:"port"`
	T       int64  `json:"t"`
	D       int64  `json:"d"`
	R       int64  `json:"r,omitempty"`
	Start   int64  `json:"start,omitempty"`
}

// Cov is a container's coverage counters (deltas in a delta line, totals
// in the final line).
type Cov struct {
	CG uint64            `json:"cg"`
	C  map[string]uint64 `json:"c"`
}

// AddrString renders a 16-byte address, v4-mapped as IPv4.
func AddrString(a [16]byte) string {
	allFF := true
	for _, b := range a {
		if b != 0xff {
			allFF = false
		}
	}
	if allFF {
		return "other"
	}
	return netip.AddrFrom16(a).Unmap().String()
}

// Encode marshals l into one or more lines of at most MaxLine bytes each,
// splitting the hists, events, cov and cgroups lists across parts.
func Encode(l Line) ([][]byte, error) {
	one, err := json.Marshal(l)
	if err != nil {
		return nil, err
	}
	if len(one)+1 <= MaxLine {
		return [][]byte{append(one, '\n')}, nil
	}
	type item struct {
		kind int
		i    int
		size int
	}
	var items []item
	add := func(kind, n int, sizeOf func(int) int) {
		for i := 0; i < n; i++ {
			items = append(items, item{kind, i, sizeOf(i)})
		}
	}
	size := func(v any) int { b, _ := json.Marshal(v); return len(b) + 1 }
	add(0, len(l.Hists), func(i int) int { return size(l.Hists[i]) })
	add(1, len(l.Events), func(i int) int { return size(l.Events[i]) })
	add(2, len(l.Cov), func(i int) int { return size(l.Cov[i]) })
	add(3, len(l.Cgroups), func(i int) int { return size(l.Cgroups[i]) })
	base := l
	base.Hists, base.Events, base.Cov, base.Cgroups = nil, nil, nil, nil
	baseSize := size(base) + 64
	var parts []Line
	cur := base
	curSize := baseSize
	for _, it := range items {
		if it.size+baseSize > MaxLine {
			return nil, fmt.Errorf("one item of %d bytes does not fit a line", it.size)
		}
		if curSize+it.size > MaxLine {
			parts = append(parts, cur)
			cur = base
			curSize = baseSize
		}
		switch it.kind {
		case 0:
			cur.Hists = append(cur.Hists, l.Hists[it.i])
		case 1:
			cur.Events = append(cur.Events, l.Events[it.i])
		case 2:
			cur.Cov = append(cur.Cov, l.Cov[it.i])
		case 3:
			cur.Cgroups = append(cur.Cgroups, l.Cgroups[it.i])
		}
		curSize += it.size
	}
	parts = append(parts, cur)
	out := make([][]byte, 0, len(parts))
	for i := range parts {
		parts[i].Part = i
		parts[i].Parts = len(parts)
		b, err := json.Marshal(parts[i])
		if err != nil {
			return nil, err
		}
		if len(b)+1 > MaxLine {
			return nil, fmt.Errorf("part %d is %d bytes", i, len(b)+1)
		}
		out = append(out, append(b, '\n'))
	}
	return out, nil
}

// Assembler collects parts of lines from one probe and returns complete
// lines once, in arrival order; duplicates (after a log reconnect) are
// dropped.
type Assembler struct {
	seen    map[[2]uint64]bool
	pending map[uint64][]*Line
	// Missing counts lines whose parts never all arrived (reported partial).
	Missing int
}

// NewAssembler returns an empty assembler.
func NewAssembler() *Assembler {
	return &Assembler{seen: map[[2]uint64]bool{}, pending: map[uint64][]*Line{}}
}

// Add takes one decoded part and returns the whole line when it is complete.
func (a *Assembler) Add(l *Line) (*Line, bool) {
	if l.Parts <= 1 {
		k := [2]uint64{l.Seq, 0}
		if a.seen[k] {
			return nil, false
		}
		a.seen[k] = true
		return l, true
	}
	k := [2]uint64{l.Seq, uint64(l.Part)}
	if a.seen[k] {
		return nil, false
	}
	a.seen[k] = true
	ps := a.pending[l.Seq]
	if ps == nil {
		ps = make([]*Line, l.Parts)
		a.pending[l.Seq] = ps
	}
	if l.Part < 0 || l.Part >= len(ps) {
		return nil, false
	}
	ps[l.Part] = l
	for _, p := range ps {
		if p == nil {
			return nil, false
		}
	}
	delete(a.pending, l.Seq)
	whole := *ps[0]
	whole.Part, whole.Parts = 0, 1
	whole.Hists, whole.Events, whole.Cov, whole.Cgroups = nil, nil, nil, nil
	for _, p := range ps {
		whole.Hists = append(whole.Hists, p.Hists...)
		whole.Events = append(whole.Events, p.Events...)
		whole.Cov = append(whole.Cov, p.Cov...)
		whole.Cgroups = append(whole.Cgroups, p.Cgroups...)
	}
	return &whole, true
}

// Flush counts lines still incomplete (a part lost to a stream gap or a log
// rotation) and forgets them.
func (a *Assembler) Flush() int {
	n := len(a.pending)
	a.Missing += n
	a.pending = map[uint64][]*Line{}
	return n
}
