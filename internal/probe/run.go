// SPDX-License-Identifier: GPL-3.0-or-later

//go:build linux

package probe

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/shirzady1934/kubectl-deadlines/internal/bpfobj"
	"github.com/shirzady1934/kubectl-deadlines/internal/hist"
	"github.com/shirzady1934/kubectl-deadlines/internal/wire"
)

// Config is the probe's configuration, from env values set by the CLI.
type Config struct {
	Session      string
	Node         string
	CgroupRoot   string
	CountStart   time.Time // wall clock, already corrected for this node's skew
	End          time.Time
	Period       time.Duration
	MaxStorages  uint64
	BudgetPerMin int // bytes per minute
	// Pods: declared container ports per pod UID, and pods known to be out
	// of scope (dropped first under the budget).
	Ports      map[string][]uint16
	OutOfScope map[string]bool
	// Cluster CIDRs; peers outside them are folded to "external". Empty:
	// no folding here (the CLI folds).
	ClusterCIDRs []netip.Prefix
	Out          io.Writer
}

type runner struct {
	cfg    Config
	l      *Loaded
	monoOf func(time.Time) uint64
	wallOf func(uint64) int64
	out    *bufio.Writer
	seq    uint64

	mu      sync.Mutex
	events  []wire.Event
	cgroups map[uint64]CgroupInfo
	sent    map[uint64]bool

	prevHist map[bpfobj.ProbeHistKey][]uint32
	prevCov  map[uint64][wireCovLen]uint64

	flushed chan struct{} // signalled when the reader has drained to a Flush

	budgetStart   time.Time
	budgetUsed    int
	dropped       uint64
	droppedEvents uint64
	step          int
	lastSnap      int64 // wall time of the previous histogram snapshot
}

// wireCovLen is the number of coverage counters (C_MAX in the probe);
// TestCovNames checks that the two agree.
const wireCovLen = len(bpfobj.ProbeCov{}.C)

// Run loads the probe, observes until cfg.End or ctx is cancelled (SIGTERM),
// and writes the final summary.
func Run(ctx context.Context, cfg Config) error {
	w := bufio.NewWriterSize(cfg.Out, 1<<16)
	defer w.Flush()
	r := &runner{cfg: cfg, out: w, cgroups: map[uint64]CgroupInfo{}, sent: map[uint64]bool{},
		prevHist: map[bpfobj.ProbeHistKey][]uint32{}, prevCov: map[uint64][wireCovLen]uint64{},
		flushed: make(chan struct{}, 1)}
	if err := r.clock(); err != nil {
		return r.fail(err)
	}
	l, err := Load(0)
	if err != nil {
		return r.fail(err)
	}
	r.l = l
	defer l.Close()
	if err := r.setup(); err != nil {
		return r.fail(err)
	}
	var uname unix.Utsname
	_ = unix.Uname(&uname)
	if err := r.write(wire.Line{Type: "header", Schema: wire.Schema, Session: cfg.Session, Node: cfg.Node,
		Wall: time.Now().UnixNano(), Kernel: unix.ByteSliceToString(uname.Release[:]),
		RecvmsgArgs: l.Kernel.RecvmsgArgs, AttachWall: time.Now().UnixNano()}); err != nil {
		return err
	}
	rd, err := ringbuf.NewReader(l.Coll.Maps["events"])
	if err != nil {
		return r.fail(err)
	}
	defer rd.Close()
	go r.readEvents(rd)

	// Ticks fall on wall-clock multiples of the period, so every node's
	// lines cover the same periods (to within its clock skew).
	if !sleepUntil(ctx, time.Now().Truncate(cfg.Period).Add(cfg.Period)) {
		return r.end(rd)
	}
	tick := time.NewTicker(cfg.Period)
	defer tick.Stop()
	rescan := time.NewTicker(2 * time.Second)
	defer rescan.Stop()
	endTimer := time.NewTimer(time.Until(cfg.End))
	defer endTimer.Stop()
	for {
		select {
		case <-tick.C:
			if err := r.delta(false); err != nil {
				return err
			}
		case <-rescan.C:
			r.scan()
		case <-endTimer.C:
			return r.end(rd)
		case <-ctx.Done():
			return r.end(rd) // SIGTERM is treated as the end time
		}
	}
}

func sleepUntil(ctx context.Context, t time.Time) bool {
	timer := time.NewTimer(time.Until(t))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (r *runner) fail(err error) error {
	_ = r.write(wire.Line{Type: "header", Schema: wire.Schema, Session: r.cfg.Session, Node: r.cfg.Node,
		Wall: time.Now().UnixNano(), Error: err.Error()})
	return err
}

// clock maps wall-clock times to the kernel's monotonic clock and back.
func (r *runner) clock() error {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return err
	}
	wall := time.Now().UnixNano()
	mono := ts.Nano()
	off := wall - mono
	r.monoOf = func(t time.Time) uint64 {
		m := t.UnixNano() - off
		if m < 0 {
			return 0
		}
		return uint64(m)
	}
	r.wallOf = func(m uint64) int64 {
		if m == 0 {
			return 0
		}
		return int64(m) + off
	}
	return nil
}

func (r *runner) setup() error {
	cfgMap := r.l.Coll.Maps["cfg"]
	c := bpfobj.ProbeRunCfg{
		CountStartNs:   r.monoOf(r.cfg.CountStart),
		GoodbyeFloorNs: uint64(time.Millisecond),
		MaxStorages:    r.cfg.MaxStorages,
	}
	if err := cfgMap.Put(uint32(0), c); err != nil {
		return fmt.Errorf("write cfg: %w", err)
	}
	r.scan()
	return nil
}

// scan tracks every kubepods cgroup and seeds the declared listening ports.
func (r *runner) scan() {
	infos, err := ScanKubepods(r.cfg.CgroupRoot)
	if err != nil {
		return
	}
	tracked := r.l.Coll.Maps["tracked"]
	listening := r.l.Coll.Maps["listening"]
	one := uint8(1)
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ci := range infos {
		if _, ok := r.cgroups[ci.ID]; ok {
			continue
		}
		r.cgroups[ci.ID] = ci
		_ = tracked.Put(ci.ID, one)
		if ci.PodUID == "" || ci.Container == "" {
			continue
		}
		for _, port := range r.cfg.Ports[ci.PodUID] {
			_ = listening.Put(bpfobj.ProbeListenKey{Cg: ci.ID, Port: uint32(port)}, one)
		}
	}
}

// readEvents is the only reader of the ring buffer (a Reader is not safe for
// concurrent use). A Flush makes it return ErrFlushed once every record
// written before the Flush has been read; that is how drainNow waits.
func (r *runner) readEvents(rd *ringbuf.Reader) {
	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			if errors.Is(err, ringbuf.ErrFlushed) {
				select {
				case r.flushed <- struct{}{}:
				default:
				}
			}
			continue
		}
		r.addEvent(rec.RawSample)
	}
}

func (r *runner) addEvent(raw []byte) {
	var e bpfobj.ProbeEvent
	if len(raw) < binary.Size(e) {
		return
	}
	if _, err := binary.Decode(raw, binary.LittleEndian, &e); err != nil {
		return
	}
	we := wire.Event{Type: e.Type, Kind: e.Kind, Role: e.Role, Unknown: e.Unknown != 0, CG: e.Cg,
		Addr: r.fold(e.Addr), Port: e.Port, T: r.wallOf(e.T), D: int64(e.D), R: int64(e.R),
		Start: r.wallOf(e.Start)}
	r.mu.Lock()
	r.events = append(r.events, we)
	r.mu.Unlock()
}

// drainNow waits until every record already in the ring buffer has been read.
func (r *runner) drainNow(rd *ringbuf.Reader) {
	select {
	case <-r.flushed:
	default:
	}
	if err := rd.Flush(); err != nil {
		return
	}
	select {
	case <-r.flushed:
	case <-time.After(2 * time.Second):
	}
}

// istioHopV6 is Istio's IPv6 inbound passthrough source.
var istioHopV6 = netip.MustParseAddr("::6")

func (r *runner) fold(a [16]byte) string {
	s := wire.AddrString(a)
	if s == "other" || len(r.cfg.ClusterCIDRs) == 0 {
		return s
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return s
	}
	// Loopback peers and ::6 are kept as they are: Istio's hop sources
	// (127.0.0.6, ::6) mark the same-pod hop for the CLI.
	if ip.IsLoopback() || ip == istioHopV6 {
		return s
	}
	for _, p := range r.cfg.ClusterCIDRs {
		if p.Contains(ip) {
			return s
		}
	}
	return "external"
}

// snapshot reads the histograms and returns the deltas since the previous
// snapshot (or the totals, when final).
func (r *runner) snapshot(final bool) []wire.Hist {
	hm := r.l.Coll.Maps["hists"]
	var k bpfobj.ProbeHistKey
	var v bpfobj.ProbeHist
	it := hm.Iterate()
	merged := map[[4]any]*wire.Hist{}
	var out []wire.Hist
	for it.Next(&k, &v) {
		cur := v.B[:]
		var d hist.H
		if final {
			for i := range d {
				if i < len(cur) {
					d[i] = uint64(cur[i])
				}
			}
		} else {
			d = hist.DeltaU32(cur, r.prevHist[k])
			cp := make([]uint32, len(cur))
			copy(cp, cur)
			r.prevHist[k] = cp
		}
		if d.Total() == 0 {
			continue
		}
		h := wire.Hist{CG: k.Cg, Addr: r.fold(k.Addr), Port: k.Port, Kind: k.Kind, Unknown: k.Unknown != 0}
		mk := [4]any{h.CG, h.Addr, h.Port, [2]uint8{h.Kind, k.Unknown}}
		if prev, ok := merged[mk]; ok {
			var acc hist.H
			acc.FromSparse(prev.B)
			acc.Add(&d)
			prev.B = acc.ToSparse()
			continue
		}
		h.B = d.ToSparse()
		merged[mk] = &h
	}
	for _, h := range merged {
		out = append(out, *h)
	}
	return out
}

func (r *runner) covs(final bool) []wire.Cov {
	cm := r.l.Coll.Maps["covs"]
	var cg uint64
	var v bpfobj.ProbeCov
	it := cm.Iterate()
	var out []wire.Cov
	for it.Next(&cg, &v) {
		var cur [wireCovLen]uint64
		copy(cur[:], v.C[:])
		prev := r.prevCov[cg]
		c := map[string]uint64{}
		for i := 0; i < wireCovLen; i++ {
			val := cur[i]
			if !final {
				val -= prev[i]
			}
			if val > 0 {
				c[wire.CovNames[i]] = val
			}
		}
		if !final {
			r.prevCov[cg] = cur
		}
		if len(c) > 0 {
			out = append(out, wire.Cov{CG: cg, C: c})
		}
	}
	return out
}

func (r *runner) newCgroups() []wire.Cgroup {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []wire.Cgroup
	for id, ci := range r.cgroups {
		if r.sent[id] || ci.PodUID == "" {
			continue
		}
		r.sent[id] = true
		out = append(out, wire.Cgroup{ID: id, PodUID: ci.PodUID, Container: ci.Container})
	}
	return out
}

func (r *runner) takeEvents() []wire.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	ev := r.events
	r.events = nil
	return ev
}

// Budget steps (docs/design.md, "Data channel"), escalated when a minute's
// lines would exceed the per-node budget and relaxed after a minute at under
// half of it. Lines of pods known to be out of scope are dropped first at
// every step above 0.
const (
	stepNone   = 0
	stepSlow   = 1   // histogram lines every 30 s instead of 10 s
	stepMerge  = 2   // per-peer server histograms merged per (container, port)
	stepDrop   = 3   // histogram lines dropped
	abandonCap = 200 // client abandonment events per line; their histograms keep the counts
)

// delta writes one delta line; force takes a histogram snapshot even at the
// 30 s step (the last line before the final summary).
func (r *runner) delta(force bool) error {
	now := time.Now()
	l := wire.Line{Type: "delta", Session: r.cfg.Session, Node: r.cfg.Node, Wall: now.UnixNano(),
		Cgroups: r.newCgroups(), Events: r.takeEvents(), Cov: r.covs(false)}
	// At the 30 s step snapshots fall on wall-clock multiples of three
	// periods, so every node's 30 s lines cover the same periods.
	slot := now.Truncate(r.cfg.Period).UnixNano() / int64(r.cfg.Period)
	if force || r.step < stepSlow || slot%3 == 0 {
		// Skipped periods are not lost: the next snapshot's delta covers them.
		l.Hists = r.snapshot(false)
		l.Since, r.lastSnap = r.lastSnap, l.Wall
	}
	r.applyBudget(&l)
	return r.write(l)
}

func (r *runner) size(l *wire.Line) int {
	lines, err := wire.Encode(*l)
	if err != nil {
		return 1 << 30
	}
	n := 0
	for _, b := range lines {
		n += len(b)
	}
	return n
}

// applyBudget fits one line into what is left of this minute's budget,
// escalating the step as needed, and records what it gave up in the line.
func (r *runner) applyBudget(l *wire.Line) {
	if r.cfg.BudgetPerMin <= 0 {
		return
	}
	// A budget minute is six periods. Ticks wake with varying lag, so the
	// minute resets half a period early: a seventh line never lands in it.
	if now := time.Now(); now.Sub(r.budgetStart) >= time.Minute-r.cfg.Period/2 {
		if r.budgetUsed < r.cfg.BudgetPerMin/2 && r.step > stepNone {
			r.step--
		}
		r.budgetStart, r.budgetUsed = now, 0
	}
	// The minute's remaining budget, shared by the periods left in it.
	left := (r.cfg.BudgetPerMin - r.budgetUsed)
	periodsLeft := int((time.Minute - time.Since(r.budgetStart)) / r.cfg.Period)
	if periodsLeft < 1 {
		periodsLeft = 1
	}
	share := left / periodsLeft
	if r.size(l) <= share && r.step == stepNone {
		return
	}
	if r.step == stepNone {
		r.step = stepSlow
	}
	if len(l.Hists) > 0 {
		share = min(3*share, left)
	}
	podOf := func(cg uint64) string {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.cgroups[cg].PodUID
	}
	keep := l.Hists[:0]
	for _, h := range l.Hists {
		if r.cfg.OutOfScope[podOf(h.CG)] {
			r.dropped++
			continue
		}
		keep = append(keep, h)
	}
	l.Hists = keep
	var ev []wire.Event
	for _, e := range l.Events {
		if !r.cfg.OutOfScope[podOf(e.CG)] {
			ev = append(ev, e)
		} else {
			r.dropped++
		}
	}
	l.Events = ev
	if r.size(l) > share {
		// Only client abandonments are sampled (their histogram has the
		// full counts); caller-left records and failures are all kept.
		kept, n := l.Events[:0], 0
		for _, e := range l.Events {
			if e.Type == wire.EvClientAbandon {
				if n >= abandonCap {
					r.droppedEvents++
					continue
				}
				n++
			}
			kept = append(kept, e)
		}
		l.Events = kept
	}
	if r.size(l) > share && r.step < stepMerge {
		r.step = stepMerge
	}
	if r.step >= stepMerge {
		l.Hists = mergeServer(l.Hists)
	}
	dropped := false
	if r.size(l) > share && len(l.Hists) > 0 {
		r.step = stepDrop
		r.dropped += uint64(len(l.Hists))
		l.Hists = nil
		dropped = true
	}
	l.Budget = &wire.Budget{Step: r.step, DroppedHists: r.dropped, SampledEvents: r.droppedEvents, Dropped: dropped}
}

// mergeServer merges the per-peer server-side histograms of each
// (container, port, kind) into one keyed by wire.MergedAddr.
func mergeServer(hs []wire.Hist) []wire.Hist {
	type key struct {
		cg   uint64
		port uint16
		kind uint8
		unk  bool
	}
	acc := map[key]*hist.H{}
	var order []key
	var out []wire.Hist
	for _, h := range hs {
		switch h.Kind {
		case wire.HServerDone, wire.HServerCensored, wire.HTimeToStop, wire.HTimeToRespond:
			k := key{h.CG, h.Port, h.Kind, h.Unknown}
			a := acc[k]
			if a == nil {
				a = &hist.H{}
				acc[k] = a
				order = append(order, k)
			}
			var d hist.H
			d.FromSparse(h.B)
			a.Add(&d)
		default:
			out = append(out, h)
		}
	}
	for _, k := range order {
		out = append(out, wire.Hist{CG: k.cg, Addr: wire.MergedAddr, Port: k.port, Kind: k.kind, Unknown: k.unk, B: acc[k].ToSparse()})
	}
	return out
}

func (r *runner) write(l wire.Line) error {
	r.seq++
	l.Seq = r.seq
	lines, err := wire.Encode(l)
	if err != nil {
		return err
	}
	for _, b := range lines {
		r.budgetUsed += len(b)
		if _, err := r.out.Write(b); err != nil {
			return err
		}
	}
	return r.out.Flush()
}

// end runs the session-end sequence (docs/design.md, "Session end").
func (r *runner) end(rd *ringbuf.Reader) error {
	cfgMap := r.l.Coll.Maps["cfg"]
	var c bpfobj.ProbeRunCfg
	if err := cfgMap.Lookup(uint32(0), &c); err == nil {
		c.Ended = 1
		var ts unix.Timespec
		if unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts) == nil {
			c.EndedNs = uint64(ts.Nano())
		}
		_ = cfgMap.Put(uint32(0), c)
	}
	// The last delta, then the walk.
	if err := r.delta(true); err != nil {
		return err
	}
	r.drainNow(rd)
	if err := r.walk(); err != nil {
		_ = r.write(wire.Line{Type: "delta", Wall: time.Now().UnixNano(), Error: "end walk: " + err.Error()})
	}
	time.Sleep(5 * time.Millisecond)
	r.drainNow(rd)
	r.l.Detach()
	return r.write(wire.Line{Type: "final", Session: r.cfg.Session, Node: r.cfg.Node, Wall: time.Now().UnixNano(),
		Ended: true, Cgroups: r.newCgroups(), Hists: r.snapshot(true), Events: r.takeEvents(), Cov: r.covs(true),
		Budget: &wire.Budget{Step: r.step, DroppedHists: r.dropped, SampledEvents: r.droppedEvents}})
}

func (r *runner) walk() error {
	if r.l.Iter == nil {
		return errors.New("no iterator program")
	}
	it, err := link.AttachIter(link.IterOptions{Program: r.l.Iter, Map: r.l.Coll.Maps["socks"]})
	if err != nil {
		return err
	}
	defer it.Close()
	f, err := it.Open()
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(io.Discard, f)
	return err
}
