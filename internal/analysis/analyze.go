// SPDX-License-Identifier: GPL-3.0-or-later

package analysis

import (
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/shirzady1934/kubectl-deadlines/internal/hist"
	"github.com/shirzady1934/kubectl-deadlines/internal/identity"
	"github.com/shirzady1934/kubectl-deadlines/internal/wire"
)

// Options are the analysis thresholds (command-line flags).
type Options struct {
	MinAbandons    uint64          // --min-abandons
	InversionShare float64         // --inversion-share
	ModeShare      float64         // share of abandonments a timeout mode must hold (0.3)
	Observed       map[string]bool // observed pod UIDs; nil observes every pod seen
	Ports          []uint16        // --port: only these container ports; empty: all
}

// DefaultOptions returns the documented defaults.
func DefaultOptions() Options {
	return Options{MinAbandons: 20, InversionShare: 0.01, ModeShare: 0.3}
}

// EdgeKey names an edge: caller workload → callee Service or workload, port.
type EdgeKey struct {
	Caller string
	Callee string
	Port   uint16
}

func (k EdgeKey) String() string { return fmt.Sprintf("%s → %s:%d", k.Caller, k.Callee, k.Port) }

type perPeriod struct {
	done, cens hist.H // server side, this edge
}

type edgeData struct {
	key            EdgeKey
	calleeWorkload string
	clientDone     hist.H
	abandon        hist.H
	serverDone     hist.H
	cens           hist.H // server-side censorings (caller-left and in flight), all periods
	leftAges       hist.H // ages at caller-left: the callee-side timeout estimate
	residue        uint64 // settled caller-left requests whose records were lost
	sidecar        bool   // the callee side is a sidecar proxy
	unknown        uint64 // observations on "protocol unknown" keys (coverage only)
	failures       map[uint8]uint64
	leftEvents     []wire.Event
	openEvents     []wire.Event
	abandonAt      []podTime // the caller's pod and close time of each abandonment record
	periods        map[int64]*perPeriod
	clientSide     bool
	merged         bool // server histograms pooled over callers (byte budget merge or key-cap fold)
	serverSide     bool
	notes          map[string]bool
}

// Verdict of a finding.
type Verdict string

const (
	Inversion          Verdict = "inversion"
	NoInversion        Verdict = "no inversion"
	InsufficientData   Verdict = "insufficient data"
	NotEvaluable       Verdict = "not evaluable"
	KeepsWorking       Verdict = "callee keeps working after its caller leaves"
	AppNotObserved     Verdict = "proxy closes at once; application not observed"
	Stops              Verdict = "callee stops (or responds at once) when its caller leaves"
	BudgetPossible     Verdict = "possible"
	BudgetEqual        Verdict = "possible (timeouts equal within tolerance)"
	BudgetNotEvaluable Verdict = "not evaluable"
)

// EdgeReport is everything reported for one edge.
type EdgeReport struct {
	Key         EdgeKey           `json:"edge"`
	Sides       string            `json:"sides"` // "both", "caller only", "callee only"
	Requests    uint64            `json:"requests"`
	P50         Dur               `json:"p50,omitempty"`
	P99         Dur               `json:"p99,omitempty"`
	Abandons    uint64            `json:"abandonments"`
	Failures    map[string]uint64 `json:"failures,omitempty"`
	Timeouts    []ModeJSON        `json:"timeouts,omitempty"`
	TimeoutNote string            `json:"timeout_note,omitempty"`
	// TimeoutWhy says why no timeout was inferred, and LongestCompleted is
	// the longest completed request for WhyNoneSeen: the table formats them,
	// TimeoutNote says it in a sentence.
	TimeoutWhy       TimeoutReason      `json:"timeout_reason,omitempty"`
	LongestCompleted Dur                `json:"longest_completed,omitempty"`
	CallerLeft       *LeftFinding       `json:"caller_left,omitempty"`
	Inversions       []InversionFinding `json:"inversion,omitempty"`
	UnknownShare     float64            `json:"protocol_unknown_share,omitempty"`
	// Propagated is the share of the abandonments that followed one of the
	// caller's own callers leaving it (the caller cancels its call then).
	Propagated float64  `json:"propagated_share,omitempty"`
	Notes      []string `json:"notes,omitempty"`
}

// TimeoutReason is why no timeout was inferred on an edge.
type TimeoutReason string

const (
	WhyUnknownProtocol TimeoutReason = "unknown_protocol"
	WhyNoRequests      TimeoutReason = "no_completed_requests"
	WhyNoneSeen        TimeoutReason = "none_seen"
	WhyTooFewAbandons  TimeoutReason = "too_few_abandons"
	WhyVaried          TimeoutReason = "varied"
	WhyNotCovered      TimeoutReason = "not_covered"
)

// Dur prints as a duration string in JSON.
type Dur time.Duration

func (d Dur) MarshalJSON() ([]byte, error) { return []byte(`"` + time.Duration(d).String() + `"`), nil }

// ModeJSON is an inferred timeout.
type ModeJSON struct {
	T     Dur     `json:"t"`
	Share float64 `json:"share"`
	Count uint64  `json:"count"`
	From  string  `json:"from"` // "caller" or "callee (misses dial time)"
}

// LeftFinding is Finding 1 for an edge.
type LeftFinding struct {
	Share      float64 `json:"share"`
	N          int     `json:"n"`
	Median     Dur     `json:"first_reaction_median"`
	AtLeast    bool    `json:"median_is_lower_bound,omitempty"`
	Responded  float64 `json:"responded_share"`
	Closed     float64 `json:"closed_share"`
	Open       float64 `json:"open_share"`
	MedRespond Dur     `json:"median_among_responded,omitempty"`
	MedStop    Dur     `json:"median_among_closed,omitempty"`
	Verdict    Verdict `json:"verdict"`
	Sampled    string  `json:"sampled,omitempty"`
}

// InversionFinding is Finding 2 for one timeout mode of an edge.
type InversionFinding struct {
	T         Dur     `json:"t"`
	TStar     Dur     `json:"t_star"`
	Surv      float64 `json:"surv"`
	Lo        float64 `json:"lo"`
	Hi        float64 `json:"hi"`
	N         uint64  `json:"n_known"`
	Censored  uint64  `json:"censored"`
	CalmShare float64 `json:"calm_period_share"`
	Verdict   Verdict `json:"verdict"`
	Pooled    string  `json:"pooled,omitempty"`
}

// BudgetFinding is Finding 3.
type BudgetFinding struct {
	Inbound  EdgeKey `json:"inbound"`
	Outbound EdgeKey `json:"outbound"`
	TIn      Dur     `json:"t_in"`
	TOut     Dur     `json:"t_out"`
	Verdict  Verdict `json:"verdict"`
}

// Report is the analysis result.
type Report struct {
	Edges    []EdgeReport      `json:"edges"`
	Budget   []BudgetFinding   `json:"budget,omitempty"`
	Coverage map[string]uint64 `json:"coverage"`
	Tested   int               `json:"inversion_tests"`
	Notes    []string          `json:"notes,omitempty"`
}

// cgKey identifies a cgroup on a node (cgroup ids are per node).
type cgKey struct {
	node string
	id   uint64
}

// Period is the delta period; NoPeriod holds counts no period can claim.
const (
	Period   = 10 * time.Second
	NoPeriod = int64(-1 << 62)
)

func isServerKind(k uint8) bool {
	switch k {
	case wire.HServerDone, wire.HServerCensored, wire.HTimeToStop, wire.HTimeToRespond:
		return true
	}
	return false
}

// Analyze builds the report from complete probe lines and the identity
// timeline.
func Analyze(lines []wire.Line, tl *identity.Timeline, opt Options) *Report {
	cgs := map[cgKey]wire.Cgroup{}
	for _, l := range lines {
		for _, c := range l.Cgroups {
			cgs[cgKey{l.Node, c.ID}] = c
		}
	}
	a := &analyzer{tl: tl, opt: opt, cgs: cgs, edges: map[EdgeKey]*edgeData{},
		calleeIn: map[string]map[int64]float64{}, callerOut: map[string]map[int64][2]uint64{},
		cov: map[string]uint64{}, hops: map[hopKey][]wire.Event{}, snatCallee: map[string]bool{},
		groups: map[groupKey]*group{}, intervals: map[string][]interval{}, nodeMerged: map[groupKey]bool{},
		ownDone: map[groupKey]map[string]bool{}, otherDone: map[groupKey]bool{}, leftAt: map[string][]int64{}}

	// The histogram lines of each node, as intervals: a line covers the time
	// since the node's previous histogram line (10 s, or 30 s under the byte
	// budget). Records are filed into the interval that holds their time,
	// so they share a period with the completions of the same interval.
	for _, l := range lines {
		if l.Type == "delta" && l.Budget != nil && l.Budget.Dropped {
			// The byte budget dropped this line's histograms: its records
			// have no completions to share a period with.
			a.intervals[l.Node] = append(a.intervals[l.Node], interval{end: l.Wall, period: NoPeriod, dropped: true})
			continue
		}
		if l.Type != "delta" || len(l.Hists) == 0 {
			continue
		}
		iv := a.intervals[l.Node]
		span := Period
		switch n := len(iv); {
		case l.Since != 0 && l.Wall > l.Since:
			span = time.Duration(l.Wall - l.Since)
		case n > 0 && l.Wall > iv[n-1].end:
			span = time.Duration(l.Wall - iv[n-1].end)
		}
		// Which server ports the budget merged in this line, and, over the
		// whole session, which peers have completion keys of their own: the
		// probe's key cap is per kind and completions fill first, and a key
		// once created is kept, so a caller with no completion key of its own
		// on a port that has an "other peers" completion key was folded.
		merged := map[[2]uint64]bool{}
		for _, h := range l.Hists {
			if !isServerKind(h.Kind) {
				continue
			}
			gk := groupKey{l.Node, h.CG, h.Port}
			switch {
			case h.Addr == wire.MergedAddr:
				merged[[2]uint64{h.CG, uint64(h.Port)}] = true
				a.nodeMerged[gk] = true
			case h.Kind != wire.HServerDone || h.Unknown:
				// only decided completion keys count: the cap counts unknown
				// keys too (adopted connections get them first)
			case h.Addr == otherAddr:
				a.otherDone[gk] = true
			default:
				if a.ownDone[gk] == nil {
					a.ownDone[gk] = map[string]bool{}
				}
				a.ownDone[gk][h.Addr] = true
			}
		}
		slots := max(1, int64(math.Round(float64(span)/float64(Period))))
		first := (l.Wall - int64(span) + int64(Period)/2) / int64(Period)
		period := first + (slots-1)/2
		a.intervals[l.Node] = append(iv, interval{end: l.Wall, period: period, first: first, last: first + slots - 1,
			scale: float64(Period) / float64(span), merged: merged})
	}

	// Deltas, and the sums the final totals are checked against.
	type rkey struct {
		node string
		cg   uint64
		addr string
		port uint16
		kind uint8
		unk  bool
	}
	sums := map[rkey]*hist.H{}
	key := func(node string, h wire.Hist) rkey {
		k := rkey{node, h.CG, h.Addr, h.Port, h.Kind, h.Unknown}
		if isServerKind(h.Kind) && a.nodeMerged[groupKey{node, h.CG, h.Port}] {
			k.addr = "" // the budget merged these server keys over peers
		}
		return k
	}
	for _, l := range lines {
		if l.Type == "delta" && len(l.Hists) > 0 {
			iv := a.intervalOf(l.Node, l.Wall)
			for _, h := range l.Hists {
				a.addHist(l.Node, iv, time.Unix(0, l.Wall), h)
				k := key(l.Node, h)
				if sums[k] == nil {
					sums[k] = &hist.H{}
				}
				var d hist.H
				d.FromSparse(h.B)
				sums[k].Add(&d)
			}
		}
		for _, e := range l.Events {
			a.addEvent(l.Node, a.intervalOf(l.Node, e.T), e)
		}
		if l.Type != "final" {
			continue
		}
		for _, c := range l.Cov {
			if !a.observedCG(l.Node, c.CG) {
				continue
			}
			for k, v := range c.C {
				a.cov[k] += v
			}
		}
		// Reconcile: what the final totals hold beyond the deltas received was
		// in lines lost from the stream. It counts toward timeouts and
		// caller-left, but in no period, so never in a calm one.
		finals := map[rkey]*hist.H{}
		addrOf := map[rkey]string{}
		for _, h := range l.Hists {
			k := key(l.Node, h)
			if finals[k] == nil {
				finals[k] = &hist.H{}
				addrOf[k] = h.Addr
				if k.addr == "" && isServerKind(h.Kind) {
					addrOf[k] = wire.MergedAddr
				}
			} else if addrOf[k] != h.Addr {
				addrOf[k] = wire.MergedAddr
			}
			var d hist.H
			d.FromSparse(h.B)
			finals[k].Add(&d)
		}
		for k, tot := range finals {
			var missing hist.H
			var any bool
			seen := sums[k]
			for i := range tot {
				var got uint64
				if seen != nil {
					got = seen[i]
				}
				if tot[i] > got {
					missing[i] = tot[i] - got
					any = true
				}
			}
			if !any {
				continue
			}
			a.recovered += missing.Total()
			a.addHist(l.Node, noInterval, time.Unix(0, l.Wall), wire.Hist{CG: k.cg, Addr: addrOf[k], Port: k.port,
				Kind: k.kind, Unknown: k.unk, B: missing.ToSparse()})
		}
	}
	a.reconcile()
	return a.findings()
}

// interval is one histogram line of a node.
type interval struct {
	end         int64              // the line's wall time
	period      int64              // the period it is filed under
	scale       float64            // normalises its counts to a 10 s period
	merged      map[[2]uint64]bool // (cgroup, port) whose server keys the budget merged in this line
	dropped     bool               // the budget dropped this line's histograms
	first, last int64              // the 10 s slots the line spans
}

// otherAddr is the peer of keys the probe's key cap folded ("other peers").
const otherAddr = "other"

// otherCallers names the caller of folded keys (identity.KindOther's label).
var otherCallers = identity.Owner{Kind: identity.KindOther}.Label()

// poolLabel says why an estimate is pooled over callers.
func poolLabel(caller string) string {
	if caller == otherCallers {
		return "pooled over callers (the probe's key cap folded them)"
	}
	return "pooled over callers (byte budget)"
}

// noInterval files counts in no period.
var noInterval = interval{period: NoPeriod}

// intervalOf returns the histogram line of a node that covers time t: the
// first one at or after t. Times after the last line (the session end) go to
// the last line when within one period of it.
func (a *analyzer) intervalOf(node string, t int64) interval {
	iv := a.intervals[node]
	i := sort.Search(len(iv), func(i int) bool { return iv[i].end >= t })
	if i < len(iv) {
		return iv[i]
	}
	if n := len(iv); n > 0 && t-iv[n-1].end < int64(Period) {
		return iv[n-1]
	}
	return noInterval
}

type analyzer struct {
	tl         *identity.Timeline
	opt        Options
	cgs        map[cgKey]wire.Cgroup
	edges      map[EdgeKey]*edgeData
	calleeIn   map[string]map[int64]float64   // callee workload → period → inbound requests per 10 s
	callerOut  map[string]map[int64][2]uint64 // caller workload → period → {bad, total}
	cov        map[string]uint64
	recovered  uint64                  // counts recovered from the final totals
	hops       map[hopKey][]wire.Event // sidecar pods: caller-left records of the proxy → app hop
	snatCallee map[string]bool         // callees that see some caller as a node address
	groups     map[groupKey]*group
	intervals  map[string][]interval        // per node, its histogram lines in order
	nodeMerged map[groupKey]bool            // server ports whose keys the byte budget merged at some point
	ownDone    map[groupKey]map[string]bool // peers with completion keys of their own, per server port
	otherDone  map[groupKey]bool            // server ports with an "other peers" completion key
	leftAt     map[string][]int64           // pod UID → times callers left it (t_left)
}

// podTime is an event time on a pod.
type podTime struct {
	pod string
	t   int64
}

// Cancellation propagation: an abandonment that closes within propWindow
// after a caller left the same pod is the pod cancelling its own call, not
// its timeout; an edge whose abandonments mostly do (propShare) has no
// timeout of its own on that call.
const (
	propWindow = 10 * time.Millisecond
	propShare  = 0.5
)

// propagatedShare is the share of e's abandonment records that followed a
// caller leaving the caller's pod.
func (a *analyzer) propagatedShare(e *edgeData) float64 {
	if len(e.abandonAt) == 0 {
		return 0
	}
	n := 0
	for _, ab := range e.abandonAt {
		ts := a.leftAt[ab.pod]
		// The last t_left at or before the close (1 ms of clock slack).
		i := sort.Search(len(ts), func(i int) bool { return ts[i] > ab.t+int64(time.Millisecond) }) - 1
		if i >= 0 && ab.t-ts[i] <= int64(propWindow) {
			n++
		}
	}
	return float64(n) / float64(len(e.abandonAt))
}

func (a *analyzer) localPod(node string, cg uint64) (*identity.Pod, string, bool) {
	c, ok := a.cgs[cgKey{node, cg}]
	if !ok {
		return nil, "", false
	}
	p, ok := a.tl.Pod(c.PodUID)
	if !ok {
		return nil, "", false
	}
	return p, p.Containers[c.Container], true
}

func (a *analyzer) observedCG(node string, cg uint64) bool {
	c, ok := a.cgs[cgKey{node, cg}]
	if !ok {
		return false
	}
	return a.opt.Observed == nil || a.opt.Observed[c.PodUID]
}

func workloadLabel(p *identity.Pod) string {
	if p.Workload != "" {
		return p.Namespace + "/" + p.Workload
	}
	return p.Namespace + "/pod/" + p.Name
}

// useSocket applies the sidecar rule: in a pod with a known proxy, only the
// proxy container's sockets give edges (the app's hop sockets are for
// caller-left settlement only).
func useSocket(p *identity.Pod, container string) (edge bool, hop bool) {
	if p.Sidecar == "" {
		return true, false
	}
	if container == p.Sidecar {
		return true, false
	}
	return false, true
}

func isHopPeer(addr string, p *identity.Pod) bool {
	if addr == "127.0.0.6" || addr == "::6" {
		return true
	}
	for _, ip := range p.IPs {
		if ip == addr {
			return true
		}
	}
	return false
}

// samePodPeer is a peer inside pod p: its own address or loopback, except
// the sidecar hop's 127.0.0.6, which relays a caller from outside.
func samePodPeer(addr string, p *identity.Pod) bool {
	if addr == "127.0.0.6" || addr == "::6" {
		return false
	}
	if ip, err := netip.ParseAddr(addr); err == nil && ip.IsLoopback() {
		return true
	}
	for _, ip := range p.IPs {
		if ip == addr {
			return true
		}
	}
	return false
}

// callee resolves the callee of a client key: a Service VIP, or a backend pod
// IP mapped back to its Service.
func (a *analyzer) callee(addr string, port uint16, at time.Time) (string, uint16, string) {
	o := a.tl.Lookup(addr, at)
	switch o.Kind {
	case identity.KindService:
		return o.Label(), port, ""
	case identity.KindPod:
		if ns, svc, sp, ok, _ := a.tl.ServiceFor(o.PodUID, addr, port); ok {
			return ns + "/svc/" + svc, sp, ""
		}
		return o.Label(), port, ""
	default:
		return o.Label(), port, string(o.Kind)
	}
}

// portOK applies --port to a container port.
func (a *analyzer) portOK(port uint16) bool {
	if len(a.opt.Ports) == 0 {
		return true
	}
	for _, p := range a.opt.Ports {
		if p == port {
			return true
		}
	}
	return false
}

// clientPortOK applies --port to a client key: the callee's container port is
// the key's port for a pod peer, or a target port of the Service port.
func (a *analyzer) clientPortOK(addr string, port uint16, at time.Time) bool {
	if len(a.opt.Ports) == 0 {
		return true
	}
	o := a.tl.Lookup(addr, at)
	if o.Kind == identity.KindService {
		for _, t := range a.tl.TargetPorts(o.Namespace, o.Name, port) {
			if a.portOK(t) {
				return true
			}
		}
		return false
	}
	return a.portOK(port)
}

func (a *analyzer) edge(k EdgeKey) *edgeData {
	e := a.edges[k]
	if e == nil {
		e = &edgeData{key: k, failures: map[uint8]uint64{}, periods: map[int64]*perPeriod{}, notes: map[string]bool{}}
		a.edges[k] = e
	}
	return e
}

// addHist adds one histogram delta of interval iv.
func (a *analyzer) addHist(node string, iv interval, at time.Time, h wire.Hist) {
	if !a.observedCG(node, h.CG) {
		return
	}
	p, ctr, ok := a.localPod(node, h.CG)
	if !ok || p.Ignored {
		return
	}
	period, scale := iv.period, iv.scale
	var d hist.H
	d.FromSparse(h.B)
	n := d.Total()
	edgeOK, _ := useSocket(p, ctr)
	switch h.Kind {
	case wire.HClientDone, wire.HClientAbandon:
		// A client key whose peer is the pod's own address is a same-pod hop
		// (the Istio proxy's upstream socket to its application): no call.
		if !edgeOK || isHopPeer(h.Addr, p) || !a.clientPortOK(h.Addr, h.Port, at) {
			return
		}
		if a.linkerdToLinkerd(p, ctr, h.Addr, at) {
			a.cov["not_covered_linkerd_proxy_to_proxy"] += n
			return
		}
		caller := workloadLabel(p)
		callee, port, note := a.callee(h.Addr, h.Port, at)
		e := a.edge(EdgeKey{caller, callee, port})
		e.clientSide = true
		if note != "" {
			e.notes["callee is "+note] = true
		}
		if h.Unknown {
			e.unknown += n
			return
		}
		if h.Kind == wire.HClientDone {
			e.clientDone.Add(&d)
		} else {
			e.abandon.Add(&d)
		}
		if period != NoPeriod {
			out := a.callerOut[caller]
			if out == nil {
				out = map[int64][2]uint64{}
				a.callerOut[caller] = out
			}
			v := out[period]
			v[1] += uint64(float64(n) * scale)
			if h.Kind == wire.HClientAbandon {
				v[0] += uint64(float64(n) * scale)
			}
			out[period] = v
		}
	default: // server-side kinds
		if !edgeOK || isHopPeer(h.Addr, p) || !a.serverPortOK(p, ctr, h.Port) {
			return // hop sockets: Finding 1 only, from events
		}
		callerO := a.tl.Lookup(h.Addr, at)
		callerL := callerO.Label()
		if h.Addr == wire.MergedAddr {
			callerL = mergedCallers
		}
		gk := groupKey{node, h.CG, h.Port}
		if h.Kind == wire.HTimeToStop || h.Kind == wire.HTimeToRespond {
			if !h.Unknown {
				a.group(gk).react += n
			}
			return
		}
		if h.Kind == wire.HServerCensored {
			// Attributed per request from the caller-left records; the
			// histogram only finds the records that were lost (reconcile).
			g := a.group(gk)
			if h.Unknown {
				return
			}
			g.hist.Add(&d)
			if a.otherDone[gk] && !a.ownDone[gk][h.Addr] && h.Addr != wire.MergedAddr {
				callerL = otherCallers // filed where this caller's records go
			}
			ek := a.serverKey(p, ctr, callerL, h.Port)
			if g.byEdge[ek] == nil {
				g.byEdge[ek] = &[2]hist.H{}
			}
			g.byEdge[ek][0].Add(&d)
			g.pods[ek] = serverRef{p, ctr}
			return
		}
		e := a.serverEdge(p, ctr, callerL, h.Port)
		if h.Addr == wire.MergedAddr || h.Addr == otherAddr {
			e.merged = true
		}
		if callerO.Kind == identity.KindNode {
			e.notes["callee sees this caller as a node address (SNAT): estimate pooled over everything behind that node"] = true
			a.snatCallee[e.key.Callee] = true
		}
		if h.Unknown {
			e.unknown += n
			return
		}
		switch h.Kind {
		case wire.HServerDone:
			e.serverDone.Add(&d)
			a.period(e, period).done.Add(&d)
			if period != NoPeriod {
				a.inbound(e.calleeWorkload, iv, float64(n)*scale)
			}
		}
	}
}

// mergedCallers names the caller of server keys the byte budget merged.
const mergedCallers = "(callers merged by the byte budget)"

// groupKey is one server port of one container on one node: the level at
// which caller-left histograms and records are reconciled, since the budget
// and the per-kind key cap pool histograms over peers but never records.
type groupKey struct {
	node string
	cg   uint64
	port uint16
}

type serverRef struct {
	p   *identity.Pod
	ctr string
}

type group struct {
	hist    hist.H                 // H_SERVER_CENSORED: every settled caller-left request
	records hist.H                 // the same requests from the records received
	react   uint64                 // settled requests counted by the reaction histograms
	byEdge  map[EdgeKey]*[2]hist.H // per edge: {histogram, records}
	pods    map[EdgeKey]serverRef
}

func (a *analyzer) group(k groupKey) *group {
	g := a.groups[k]
	if g == nil {
		g = &group{byEdge: map[EdgeKey]*[2]hist.H{}, pods: map[EdgeKey]serverRef{}}
		a.groups[k] = g
	}
	return g
}

// reconcile adds, in no period, the settled caller-left requests the
// histograms counted but whose records were lost (ring buffer drops), to the
// edges whose histograms hold more than their records.
func (a *analyzer) reconcile() {
	for _, g := range a.groups {
		var lost uint64
		for b := range g.hist {
			if g.hist[b] <= g.records[b] {
				continue
			}
			left := g.hist[b] - g.records[b]
			for _, ek := range sortedKeys(g.byEdge) {
				hr := g.byEdge[ek]
				if left == 0 {
					break
				}
				if hr[0][b] <= hr[1][b] {
					continue
				}
				n := min(hr[0][b]-hr[1][b], left)
				left -= n
				lost += n
				ref := g.pods[ek]
				e := a.edge(ek)
				e.serverSide = true
				e.calleeWorkload = workloadLabel(ref.p)
				e.sidecar = ref.p.Sidecar != ""
				e.merged = e.merged || ek.Caller == mergedCallers || ek.Caller == otherCallers
				e.cens[b] += n
				e.leftAges[b] += n
				e.residue += n
				a.period(e, NoPeriod).cens[b] += n
			}
		}
		if lost > 0 || g.react > uint64(g.records.Total()) {
			for ek := range g.byEdge {
				if e := a.edges[ek]; e != nil {
					e.notes["partial: caller-left records were lost; Finding 1's reaction comes from those received"] = true
				}
			}
		}
	}
}

func sortedKeys(m map[EdgeKey]*[2]hist.H) []EdgeKey {
	ks := make([]EdgeKey, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool { return ks[i].String() < ks[j].String() })
	return ks
}

func (a *analyzer) period(e *edgeData, period int64) *perPeriod {
	pp := e.periods[period]
	if pp == nil {
		pp = &perPeriod{}
		e.periods[period] = pp
	}
	return pp
}

func (a *analyzer) inbound(callee string, iv interval, n float64) {
	if iv.period == NoPeriod {
		return
	}
	in := a.calleeIn[callee]
	if in == nil {
		in = map[int64]float64{}
		a.calleeIn[callee] = in
	}
	// The rate holds over every slot the line spans: a 30 s line on one
	// node shares its slots with 10 s lines of the callee's other nodes.
	first, last := iv.first, iv.last
	if last < first {
		first, last = iv.period, iv.period
	}
	for s := first; s <= last; s++ {
		in[s] += n
	}
}

// serverPortOK applies --port to a server key: Istio's inbound port 15006
// stands for the container ports its Service ports target.
func (a *analyzer) serverPortOK(p *identity.Pod, ctr string, port uint16) bool {
	if len(a.opt.Ports) == 0 {
		return true
	}
	if p.Sidecar != "" && ctr == p.Sidecar && port == istioInbound && len(p.IPs) > 0 {
		sps := a.tl.ServicePortsOf(p.UID, p.IPs[0])
		if len(sps) == 0 {
			return true
		}
		for _, sp := range sps {
			if a.portOK(sp.Target) {
				return true
			}
		}
		return false
	}
	return a.portOK(port)
}

// serverKey returns the edge key of a server-side key of pod p: the callee is
// the Service port that targets the container port, else the workload. In
// Istio's REDIRECT mode the proxy's inbound sockets have local port 15006:
// they are attributed to the pod's Service port when only one targets the
// pod, otherwise to the pod with the reason.
func (a *analyzer) serverKey(p *identity.Pod, ctr, caller string, port uint16) EdgeKey {
	k, _ := a.serverKeyNote(p, ctr, caller, port)
	return k
}

func (a *analyzer) serverKeyNote(p *identity.Pod, ctr, caller string, port uint16) (EdgeKey, string) {
	calleeW := workloadLabel(p)
	callee, cport := calleeW, port
	note := ""
	ip := ""
	if len(p.IPs) > 0 {
		ip = p.IPs[0]
	}
	if p.Sidecar != "" && ctr == p.Sidecar && port == istioInbound {
		sps := a.tl.ServicePortsOf(p.UID, ip)
		if len(sps) == 1 {
			callee, cport = sps[0].Namespace+"/svc/"+sps[0].Service, sps[0].Port
		} else {
			note = fmt.Sprintf("inbound via sidecar: %d Service ports target this pod, so the edge is per pod", len(sps))
		}
	} else if ns, svc, sp, ok, why := a.tl.ServiceFor(p.UID, ip, port); ok {
		callee, cport = ns+"/svc/"+svc, sp
	} else if strings.Contains(why, "map to") {
		note = why + "; the edge is per pod"
	}
	return EdgeKey{caller, callee, cport}, note
}

// serverEdge returns (creating it) the edge of a server-side key of pod p.
func (a *analyzer) serverEdge(p *identity.Pod, ctr, caller string, port uint16) *edgeData {
	k, note := a.serverKeyNote(p, ctr, caller, port)
	e := a.edge(k)
	e.serverSide = true
	e.calleeWorkload = workloadLabel(p)
	if p.Sidecar != "" {
		e.sidecar = true
	}
	if note != "" {
		e.notes[note] = true
	}
	return e
}

// istioInbound is the local port of Istio's inbound sockets in REDIRECT mode.
const istioInbound = 15006

func (a *analyzer) addEvent(node string, iv interval, ev wire.Event) {
	if !a.observedCG(node, ev.CG) {
		return
	}
	p, ctr, ok := a.localPod(node, ev.CG)
	if !ok || p.Ignored {
		return
	}
	if ev.Unknown {
		return // protocol not decided as measured: coverage only
	}
	period, scale := iv.period, iv.scale
	at := time.Unix(0, ev.T)
	edgeOK, appInSidecarPod := useSocket(p, ctr)
	hopPeer := isHopPeer(ev.Addr, p)
	switch ev.Type {
	case wire.EvClientFailure, wire.EvClientAbandon:
		if !edgeOK || hopPeer || !a.clientPortOK(ev.Addr, ev.Port, at) || a.linkerdToLinkerd(p, ctr, ev.Addr, at) {
			return
		}
		callee, port, _ := a.callee(ev.Addr, ev.Port, at)
		e := a.edge(EdgeKey{workloadLabel(p), callee, port})
		if ev.Type == wire.EvClientAbandon {
			// The abandonment histograms carry the counts; the record is
			// kept for the propagation check.
			e.abandonAt = append(e.abandonAt, podTime{p.UID, ev.T})
			return
		}
		e.failures[ev.Kind]++
		if period != NoPeriod {
			out := a.callerOut[workloadLabel(p)]
			if out == nil {
				out = map[int64][2]uint64{}
				a.callerOut[workloadLabel(p)] = out
			}
			v := out[period]
			v[0]++
			v[1]++
			out[period] = v
		}
	case wire.EvCallerLeft, wire.EvOpenLeft, wire.EvOpenInflight:
		// A caller from outside the pod (the sidecar hop relays one); a
		// peer at the pod's own address is the pod's own call, captured by
		// its sidecar's outbound listener.
		if ev.Type == wire.EvCallerLeft && !samePodPeer(ev.Addr, p) {
			a.leftAt[p.UID] = append(a.leftAt[p.UID], ev.T)
		}
		if !a.serverPortOK(p, ctr, ev.Port) && !(hopPeer && appInSidecarPod) {
			return
		}
		if hopPeer || appInSidecarPod {
			// The proxy → app hop of a sidecar pod: caller-left settlement
			// only, per callee port (its peer is always the proxy). Same-pod
			// hops in pods without a sidecar are not used.
			if p.Sidecar != "" && appInSidecarPod && hopPeer && ev.Type != wire.EvOpenInflight {
				k := hopKey{workloadLabel(p), ev.Port}
				a.hops[k] = append(a.hops[k], ev)
			}
			return
		}
		// The caller is the address owner when it left (T = t_left); in an
		// interval whose server keys the budget merged, the merged edge.
		caller := a.tl.Lookup(ev.Addr, at).Label()
		ck := [2]uint64{ev.CG, uint64(ev.Port)}
		merged := iv.merged[ck] || (iv.dropped && a.nodeMerged[groupKey{node, ev.CG, ev.Port}])
		if merged {
			caller = mergedCallers
		} else if gk := (groupKey{node, ev.CG, ev.Port}); a.otherDone[gk] && !a.ownDone[gk][ev.Addr] {
			// This caller's completions went to "other peers" (the key cap):
			// its records go there too.
			caller, merged = otherCallers, true
		}
		e := a.serverEdge(p, ctr, caller, ev.Port)
		if merged {
			e.merged = true
		}
		b := hist.Bucket(time.Duration(ev.D))
		switch ev.Type {
		case wire.EvCallerLeft:
			e.leftEvents = append(e.leftEvents, ev)
			e.cens[b]++
			e.leftAges[b]++
			a.period(e, period).cens[b]++
			a.inbound(e.calleeWorkload, iv, scale)
			g := a.group(groupKey{node, ev.CG, ev.Port})
			g.records[b]++
			if g.byEdge[e.key] == nil {
				g.byEdge[e.key] = &[2]hist.H{}
			}
			g.byEdge[e.key][1][b]++
			g.pods[e.key] = serverRef{p, ctr}
		case wire.EvOpenLeft:
			e.openEvents = append(e.openEvents, ev)
			e.leftAges[b]++
			e.cens[b]++
			a.period(e, period).cens[b]++
			a.inbound(e.calleeWorkload, iv, scale)
		case wire.EvOpenInflight:
			// Still in flight at the end: censored at (end − start), in the
			// end's period; not an abandonment age, so not in leftAges.
			e.openEvents = append(e.openEvents, ev)
			e.cens[b]++
			a.period(e, period).cens[b]++
		}
	}
}

type hopKey struct {
	callee string
	port   uint16
}

// linkerdToLinkerd reports a linkerd-proxy outbound socket whose peer pod
// also runs linkerd-proxy: proxy-to-proxy traffic is multiplexed.
func (a *analyzer) linkerdToLinkerd(p *identity.Pod, ctr, addr string, at time.Time) bool {
	if p.Sidecar != "linkerd-proxy" || ctr != p.Sidecar {
		return false
	}
	o := a.tl.Lookup(addr, at)
	if o.Kind != identity.KindPod {
		return false
	}
	peer, ok := a.tl.Pod(o.PodUID)
	return ok && peer.Sidecar == "linkerd-proxy"
}

func median64(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	s := append([]float64(nil), vals...)
	sort.Float64s(s)
	return s[len(s)/2]
}

// calm returns the periods calm for a callee workload (docs: "Calm periods").
func (a *analyzer) calm(callee string) map[int64]bool {
	in := a.calleeIn[callee]
	if len(in) == 0 {
		return nil
	}
	var counts []float64
	for _, c := range in {
		counts = append(counts, c)
	}
	med := median64(counts)
	bandW := math.Max(0.25*med, 2*math.Sqrt(med))
	out := a.callerOut[callee]
	var shares []float64
	for _, v := range out {
		if v[1] > 0 {
			shares = append(shares, float64(v[0])/float64(v[1]))
		}
	}
	limit := math.Max(2*median64(shares), 0.005)
	calm := map[int64]bool{}
	for p, c := range in {
		if math.Abs(c-med) > bandW {
			continue
		}
		if v, ok := out[p]; ok && v[1] > 0 && float64(v[0])/float64(v[1]) > limit {
			continue
		}
		calm[p] = true
	}
	return calm
}

func (a *analyzer) findings() *Report {
	r := &Report{Coverage: a.cov}
	keys := make([]EdgeKey, 0, len(a.edges))
	for k := range a.edges {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
	timeouts := map[EdgeKey][]Mode{}
	propagated := map[EdgeKey]bool{}
	for _, ts := range a.leftAt {
		sort.Slice(ts, func(i, j int) bool { return ts[i] < ts[j] })
	}
	for _, k := range keys {
		e := a.edges[k]
		er := EdgeReport{Key: k, Failures: map[string]uint64{}}
		switch {
		case e.clientSide && e.serverSide:
			er.Sides = "both"
		case e.clientSide:
			er.Sides = "caller only"
		default:
			er.Sides = "callee only"
		}
		done := e.clientDone
		if !e.clientSide {
			done = e.serverDone
		}
		er.Requests = done.Total() + e.abandon.Total()
		if done.Total() > 0 {
			er.P50, er.P99 = Dur(done.Quantile(0.5)), Dur(done.Quantile(0.99))
		}
		er.Abandons = e.abandon.Total()
		for kind, n := range e.failures {
			er.Failures[map[uint8]string{wire.FailReset: "reset", wire.FailPeerFIN: "peer closed",
				wire.FailConnect: "connect failed"}[kind]] = n
		}
		if tot := float64(er.Requests + e.unknown); e.unknown > 0 && tot > 0 {
			er.UnknownShare = float64(e.unknown) / tot
		}
		// Timeout inference.
		modes := InferTimeouts(&e.abandon, a.opt.MinAbandons, a.opt.ModeShare)
		from := "caller"
		if !e.clientSide && e.leftAges.Total() >= a.opt.MinAbandons {
			modes = InferTimeouts(&e.leftAges, a.opt.MinAbandons, a.opt.ModeShare)
			from = "callee (misses dial time)"
		}
		if len(modes) > 0 && e.clientSide {
			er.Propagated = a.propagatedShare(e)
			if er.Propagated >= propShare {
				propagated[k] = true
				from = "caller, when its own caller left (cancellation propagated)"
			}
		}
		switch {
		case len(modes) > 0:
			for _, m := range modes {
				er.Timeouts = append(er.Timeouts, ModeJSON{Dur(m.Median), m.Share, m.Count, from})
			}
			timeouts[k] = modes
		case done.Total() == 0 && e.abandon.Total() == 0 && e.unknown > 0:
			// Only connections whose protocol is unknown (most often opened
			// before the probe started): nothing was measured.
			er.TimeoutNote = "not measured: protocol unknown (connections opened before the probe started, or not interpretable)"
			er.TimeoutWhy = WhyUnknownProtocol
		case done.Total() == 0 && e.abandon.Total() == 0:
			er.TimeoutNote, er.TimeoutWhy = "no completed requests", WhyNoRequests
		case e.abandon.Total() == 0 && e.clientSide:
			er.LongestCompleted = Dur(hist.Upper(done.MaxBucket()))
			er.TimeoutNote = fmt.Sprintf("no timeout observed (longest completed request %v)", time.Duration(er.LongestCompleted))
			er.TimeoutWhy = WhyNoneSeen
		case e.abandon.Total() < a.opt.MinAbandons:
			er.TimeoutNote = fmt.Sprintf("%d abandonments, fewer than --min-abandons", e.abandon.Total())
			er.TimeoutWhy = WhyTooFewAbandons
		default:
			er.TimeoutNote, er.TimeoutWhy = "abandons at varied times (no single timeout)", WhyVaried
		}
		// Finding 1.
		if lf := a.leftFinding(e, modes); lf != nil {
			er.CallerLeft = lf
		}
		// Finding 2.
		switch {
		case len(modes) == 0:
		case propagated[k]:
			// Not a timeout of this call: the caller's callers' timeouts,
			// which their own edges are judged on.
			er.Inversions = []InversionFinding{{Verdict: NotEvaluable,
				Pooled: "abandonments follow the caller's own callers leaving (cancellation propagated)"}}
		case !e.serverSide && a.snatCallee[k.Callee]:
			er.Inversions = []InversionFinding{{Verdict: NotEvaluable,
				Pooled: "callee sees this caller as a node address (SNAT)"}}
		default:
			er.Inversions = a.inversions(e, modes)
			for _, inv := range er.Inversions {
				if inv.Verdict == Inversion || inv.Verdict == NoInversion || inv.Verdict == InsufficientData {
					r.Tested++
				}
			}
		}
		if a.tl.IsNotCovered(k.Callee, k.Port) || a.podPortNotCovered(e) {
			er.Notes = append(er.Notes, "port declared HTTP/2, gRPC or a mesh tunnel: not covered (requests are multiplexed)")
			er.Timeouts, er.Inversions, er.CallerLeft = nil, nil, nil
			er.TimeoutNote, er.TimeoutWhy, er.LongestCompleted = "not covered", WhyNotCovered, 0
		}
		if e.merged {
			for i := range er.Inversions {
				if !strings.Contains(er.Inversions[i].Pooled, "pooled over callers") {
					er.Inversions[i].Pooled = strings.TrimSpace(er.Inversions[i].Pooled + " " + poolLabel(k.Caller))
				}
			}
		}
		for n := range e.notes {
			er.Notes = append(er.Notes, n)
		}
		sort.Strings(er.Notes)
		r.Edges = append(r.Edges, er)
	}
	r.Budget = budget(keys, a.edges, timeouts, propagated)
	if a.recovered > 0 {
		r.Notes = append(r.Notes, fmt.Sprintf("%d requests came only in the final totals (log lines lost); they count toward timeouts but in no calm period", a.recovered))
	}
	if r.Tested > 0 {
		r.Notes = append(r.Notes, fmt.Sprintf("%d inversion verdicts tested; up to %.1f false inversion flags are expected (each is one side of a 95%% interval)",
			r.Tested, 0.025*float64(r.Tested)))
	}
	return r
}

func (a *analyzer) podPortNotCovered(e *edgeData) bool {
	for _, p := range a.tl.PodList() {
		if workloadLabel(p) != e.calleeWorkload {
			continue
		}
		for _, port := range p.NotCovered {
			if port == e.key.Port {
				return true
			}
		}
	}
	return false
}

func (a *analyzer) leftFinding(e *edgeData, modes []Mode) *LeftFinding {
	nLeft := len(e.leftEvents)
	var nOpen int
	for _, ev := range e.openEvents {
		if ev.Type == wire.EvOpenLeft {
			nOpen++
		}
	}
	if nLeft+nOpen == 0 && e.residue == 0 {
		return nil
	}
	// The share comes from this edge's own (proxy or application) sockets;
	// the reaction, in a sidecar pod, from the proxy → app hop.
	left, open := e.leftEvents, e.openEvents
	appNotSeen := false
	if e.sidecar {
		var hl, ho []wire.Event
		for _, port := range a.hopPorts(e) {
			for _, ev := range a.hops[hopKey{e.calleeWorkload, port}] {
				if ev.Type == wire.EvCallerLeft {
					hl = append(hl, ev)
				} else {
					ho = append(ho, ev)
				}
			}
		}
		if len(hl)+len(ho) > 0 {
			left, open = hl, ho
		} else {
			appNotSeen = true
		}
	}
	var evs []Event
	var resp, stop []Event
	var ages []float64
	for _, ev := range left {
		d := time.Duration(ev.R)
		evs = append(evs, Event{D: d})
		if ev.Kind == wire.RxRespond {
			resp = append(resp, Event{D: d})
		} else {
			stop = append(stop, Event{D: d})
		}
		ages = append(ages, float64(ev.D))
	}
	nOpenR := 0
	for _, ev := range open {
		if ev.Type != wire.EvOpenLeft {
			continue
		}
		nOpenR++
		evs = append(evs, Event{D: time.Duration(ev.R), Censored: true})
		ages = append(ages, float64(ev.D))
	}
	// The histograms count every settled request, also those whose records
	// were lost.
	total := uint64(nLeft) + e.residue + uint64(nOpen)
	served := e.serverDone.Total() + total
	nr := len(resp) + len(stop) + nOpenR
	lf := &LeftFinding{N: int(total), Share: float64(total) / float64(served)}
	if nr > 0 {
		lf.Responded = float64(len(resp)) / float64(nr)
		lf.Closed = float64(len(stop)) / float64(nr)
		lf.Open = float64(nOpenR) / float64(nr)
	}
	if e.residue > 0 {
		lf.Sampled = strings.TrimSpace(lf.Sampled + fmt.Sprintf(" reaction from %d of %d settled requests (records lost)",
			nLeft, uint64(nLeft)+e.residue))
	}
	if appNotSeen {
		lf.Verdict = AppNotObserved
		return lf
	}
	if len(evs) == 0 {
		lf.Verdict = InsufficientData
		return lf
	}
	med, ok := KMMedian(evs)
	lf.Median, lf.AtLeast = Dur(med), !ok
	if m, ok := KMMedian(resp); ok {
		lf.MedRespond = Dur(m)
	}
	if m, ok := KMMedian(stop); ok {
		lf.MedStop = Dur(m)
	}
	var t time.Duration
	if len(modes) > 0 {
		t = modes[0].Median
	} else {
		t = time.Duration(median64(ages))
	}
	threshold := time.Duration(math.Max(float64(5*time.Millisecond), 0.05*float64(t)))
	switch {
	case !ok && med < threshold:
		lf.Verdict = InsufficientData
	case med >= threshold:
		lf.Verdict = KeepsWorking
	default:
		lf.Verdict = Stops
	}
	return lf
}

// hopPorts returns the application container ports behind a sidecar edge's
// callee port: the Service port's target ports, else every hop port seen.
func (a *analyzer) hopPorts(e *edgeData) []uint16 {
	if i := strings.Index(e.key.Callee, "/svc/"); i > 0 {
		if t := a.tl.TargetPorts(e.key.Callee[:i], e.key.Callee[i+5:], e.key.Port); len(t) > 0 {
			return t
		}
	}
	var out []uint16
	for k := range a.hops {
		if k.callee == e.calleeWorkload {
			out = append(out, k.port)
		}
	}
	return out
}

// pooledEdge returns the edge that pools the callers of k's callee port: the
// byte budget's merged keys, else the key cap's "other peers".
func (a *analyzer) pooledEdge(k EdgeKey) *edgeData {
	if m := a.edges[EdgeKey{mergedCallers, k.Callee, k.Port}]; m != nil && m.serverSide {
		return m
	}
	if m := a.edges[EdgeKey{otherCallers, k.Callee, k.Port}]; m != nil && m.serverSide {
		return m
	}
	return nil
}

func (a *analyzer) inversions(e *edgeData, modes []Mode) []InversionFinding {
	pooled := ""
	if m := a.pooledEdge(e.key); !e.serverSide || (m != nil && e.serverDone.Total() == 0 && e.cens.Total() == 0) {
		// Where the byte budget merged the callee's histograms over its
		// callers, the merged estimate stands in, labelled pooled.
		// (also for an edge whose only server data is "protocol unknown")
		if m == nil {
			return []InversionFinding{{Verdict: NotEvaluable, Pooled: "callee not observed"}}
		}
		e, pooled = m, poolLabel(m.key.Caller)
	}
	calm := a.calm(e.calleeWorkload)
	srcs := []*edgeData{e}
	if m := a.edges[EdgeKey{mergedCallers, e.key.Callee, e.key.Port}]; m != nil && m.serverSide && m != e && pooled == "" {
		// The byte budget merged this callee port's histograms over callers
		// on some node or in some interval: this caller's requests there
		// are only in the merged estimate.
		srcs, pooled = append(srcs, m), poolLabel(mergedCallers)
	}
	var done, cens hist.H
	var calmN, allN int
	seen := map[int64]bool{}
	for _, src := range srcs {
		for p, pp := range src.periods {
			if !seen[p] {
				seen[p] = true
				allN++
				if calm[p] {
					calmN++
				}
			}
			if calm[p] {
				done.Add(&pp.done)
				cens.Add(&pp.cens)
			}
		}
	}
	calmShare := 0.0
	if allN > 0 {
		calmShare = float64(calmN) / float64(allN)
	}
	var out []InversionFinding
	for i, m := range modes {
		f := InversionFinding{T: Dur(m.Median), CalmShare: calmShare, Pooled: pooled}
		if i == 0 && len(modes) > 1 {
			f.Pooled = strings.TrimSpace(f.Pooled + " pooled with the longer-timeout traffic")
		}
		tstar := m.Median - Tolerance(m.Median)
		f.TStar = Dur(tstar)
		if tstar < m.Median/2 {
			f.Verdict = NotEvaluable
			f.Pooled = strings.TrimSpace(f.Pooled + " timeout within inference tolerance")
			out = append(out, f)
			continue
		}
		s := SurvivalAt(&done, &cens, tstar)
		f.Surv, f.Lo, f.Hi, f.N, f.Censored = s.S, s.Lo, s.Hi, s.N, s.Censored
		switch {
		case s.N == 0:
			f.Verdict = InsufficientData
		case s.Lo >= a.opt.InversionShare:
			f.Verdict = Inversion
		case s.Hi < a.opt.InversionShare:
			f.Verdict = NoInversion
		default:
			f.Verdict = InsufficientData
		}
		out = append(out, f)
	}
	return out
}

// budget is Finding 3 over every (inbound A→B, outbound B→C) pair.
// An outbound edge whose abandonments are propagated cancellations is no
// violation: its call ends when the inbound caller leaves.
func budget(keys []EdgeKey, edges map[EdgeKey]*edgeData, timeouts map[EdgeKey][]Mode, propagated map[EdgeKey]bool) []BudgetFinding {
	var out []BudgetFinding
	for _, in := range keys {
		tin, ok := timeouts[in]
		if !ok {
			continue
		}
		calleeW := edges[in].calleeWorkload
		if calleeW == "" {
			calleeW = in.Callee
		}
		for _, o := range keys {
			if o.Caller != calleeW && o.Caller != in.Callee {
				continue
			}
			tout, ok := timeouts[o]
			if !ok || propagated[o] {
				continue
			}
			TIn, TOut := tin[0].Median, tout[len(tout)-1].Median
			tol := Tolerance(TIn) + Tolerance(TOut)
			var v Verdict
			switch {
			case TOut > TIn+tol:
				v = BudgetPossible
			case TOut >= TIn-tol && TIn >= 10*time.Millisecond:
				v = BudgetEqual
			case TOut >= TIn-tol:
				v = BudgetNotEvaluable
			default:
				continue
			}
			out = append(out, BudgetFinding{Inbound: in, Outbound: o, TIn: Dur(TIn), TOut: Dur(TOut), Verdict: v})
		}
	}
	return out
}
