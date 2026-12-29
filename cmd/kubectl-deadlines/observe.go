// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/signal"
	"os/user"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/kubernetes"

	"github.com/shirzady1934/kubectl-deadlines/internal/analysis"
	"github.com/shirzady1934/kubectl-deadlines/internal/cluster"
	"github.com/shirzady1934/kubectl-deadlines/internal/identity"
	"github.com/shirzady1934/kubectl-deadlines/internal/probe"
	"github.com/shirzady1934/kubectl-deadlines/internal/report"
	"github.com/shirzady1934/kubectl-deadlines/internal/session"
	"github.com/shirzady1934/kubectl-deadlines/internal/wire"
)

type observeOpts struct {
	namespaces     []string
	all            bool
	selector       string
	dur            time.Duration
	ports          []uint
	minAbandons    uint64
	inversionShare string
	maxTotalRate   string
	sessionFile    string
	from           string
	yes            bool
}

const (
	perNodeBudget = 2 << 20 // bytes per minute
	startLead     = 20 * time.Second
	endGrace      = 45 * time.Second
)

func observeCmd(g *globals) *cobra.Command {
	o := &observeOpts{}
	c := &cobra.Command{
		Use:   "observe",
		Short: "Observe pods for a while, then report timeouts, inversions and wasted work",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			opt, err := o.analysisOptions()
			if err != nil {
				return err
			}
			switch g.output {
			case "table", "json", "dot":
			default:
				return fmt.Errorf("--output %q: want table, json or dot", g.output)
			}
			if o.from != "" {
				return fromFile(cmd.OutOrStdout(), g.output, o.from, opt)
			}
			return observe(cmd.Context(), g, o, opt, cmd.OutOrStdout(), cmd.ErrOrStderr(), cmd.InOrStdin())
		},
	}
	f := c.Flags()
	f.StringArrayVarP(&o.namespaces, "namespace", "n", nil, "namespace to observe (repeatable)")
	f.BoolVarP(&o.all, "all-namespaces", "A", false, "observe every namespace except kube-system and the tool namespace")
	f.StringVarP(&o.selector, "selector", "l", "", "label selector of the pods to observe")
	f.DurationVar(&o.dur, "for", 10*time.Minute, "how long to observe")
	f.UintSliceVar(&o.ports, "port", nil, "only this container port (repeatable)")
	f.Uint64Var(&o.minAbandons, "min-abandons", 20, "abandonments an edge needs before its timeout is inferred")
	f.StringVar(&o.inversionShare, "inversion-share", "1%", "share of requests past t* that counts as an inversion")
	f.StringVar(&o.maxTotalRate, "max-total-rate", "64Mi/min", "cap on log bytes per minute from all probes together")
	f.StringVar(&o.sessionFile, "session-file", "", "where to write the session file (default kd-<session>.kd)")
	f.StringVar(&o.from, "from", "", "rebuild the report from a session file; touches no cluster")
	f.BoolVar(&o.yes, "yes", false, "do not ask before creating probe Jobs")
	return c
}

func (o *observeOpts) analysisOptions() (analysis.Options, error) {
	opt := analysis.DefaultOptions()
	opt.MinAbandons = o.minAbandons
	s := strings.TrimSpace(o.inversionShare)
	div := 1.0
	if strings.HasSuffix(s, "%") {
		s, div = strings.TrimSuffix(s, "%"), 100
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v <= 0 || v/div >= 1 {
		return opt, fmt.Errorf("--inversion-share %q: want a share such as 1%% or 0.01", o.inversionShare)
	}
	opt.InversionShare = v / div
	if o.minAbandons < 1 {
		return opt, errors.New("--min-abandons must be at least 1")
	}
	return opt, nil
}

func parseRate(s string) (int, error) {
	s = strings.TrimSuffix(strings.TrimSpace(s), "/min")
	mult := 1
	for suf, m := range map[string]int{"Ki": 1 << 10, "Mi": 1 << 20, "Gi": 1 << 30} {
		if strings.HasSuffix(s, suf) {
			s, mult = strings.TrimSuffix(s, suf), m
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("--max-total-rate %q: want e.g. 64Mi/min", s)
	}
	return n * mult, nil
}

func fromFile(w io.Writer, format, path string, opt analysis.Options) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	s, err := session.Read(f)
	if err != nil {
		return err
	}
	opt.Observed = s.Meta.Observed
	opt.Ports = s.Meta.Ports
	return print(w, format, header(s.Meta), analysis.Analyze(s.Lines, s.Timeline, opt))
}

func header(m *session.Meta) report.Header {
	return report.Header{Session: m.ID, Start: m.CountStart, End: m.End, Nodes: m.Nodes, Notes: m.Notes}
}

func print(w io.Writer, format string, h report.Header, r *analysis.Report) error {
	switch format {
	case "json":
		return report.JSON(w, h, r)
	case "dot":
		return report.Dot(w, h, r)
	default:
		h.Width = termWidth(w)
		return report.Table(w, h, r)
	}
}

// termWidth is the table's width: the terminal's, or piped, $COLUMNS or 120.
func termWidth(w io.Writer) int {
	if f, ok := w.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		if wd, _, err := term.GetSize(int(f.Fd())); err == nil && wd > 0 {
			return wd
		}
	}
	if c, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && c > 0 {
		return c
	}
	return 120
}

// origin identifies this machine and user, so cleanup's default touches only
// sessions started here.
func origin() string {
	host, _ := os.Hostname()
	u, _ := user.Current()
	name := ""
	if u != nil {
		name = u.Uid
	}
	h := sha256.Sum256([]byte(host + "\x00" + name))
	return hex.EncodeToString(h[:])[:16]
}

func newSessionID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

type run struct {
	g       *globals
	o       *observeOpts
	cs      kubernetes.Interface
	sel     labels.Selector
	scope   cluster.Scope
	watcher *cluster.Watcher
	meta    *session.Meta
	sw      *session.Writer
	budget  int
	cidrs   string
	stderr  io.Writer

	mu          sync.Mutex
	lines       []wire.Line
	jobs        map[string]string // node → Job name
	wg          sync.WaitGroup
	finals      map[string]bool
	lastSeq     map[string]uint64
	gaps        map[string]uint64
	budgetSteps map[string]*wire.Budget
	badSchema   map[string]bool
	// lowMemory: nodes without the free memory a probe requests, and their
	// status; they get no probe.
	lowMemory map[ /*node*/ string] /*status*/ string
}

func observe(ctx context.Context, g *globals, o *observeOpts, opt analysis.Options, stdout, stderr io.Writer, stdin io.Reader) error {
	if !o.all && len(o.namespaces) == 0 {
		return errors.New("name the namespaces to observe with --namespace, or use --all-namespaces")
	}
	if o.all && len(o.namespaces) > 0 {
		return errors.New("--namespace and --all-namespaces exclude each other")
	}
	if g.image == "" || !strings.Contains(g.image, "@sha256:") {
		return fmt.Errorf("--image %q: give the probe image by digest (ref@sha256:…)", g.image)
	}
	if o.dur < time.Minute {
		return errors.New("--for must be at least 1m")
	}
	total, err := parseRate(o.maxTotalRate)
	if err != nil {
		return err
	}
	sel, err := labels.Parse(o.selector)
	if err != nil {
		return fmt.Errorf("--selector: %w", err)
	}
	rc, err := g.flags.ToRESTConfig()
	if err != nil {
		return err
	}
	cs, err := kubernetes.NewForConfig(rc)
	if err != nil {
		return err
	}
	var ports []uint16
	for _, p := range o.ports {
		if p == 0 || p > 65535 {
			return fmt.Errorf("--port %d out of range", p)
		}
		ports = append(ports, uint16(p))
	}
	r := &run{g: g, o: o, cs: cs, sel: sel, stderr: stderr, jobs: map[string]string{}, finals: map[string]bool{},
		lastSeq: map[string]uint64{}, gaps: map[string]uint64{}, budgetSteps: map[string]*wire.Budget{}, badSchema: map[string]bool{},
		scope: cluster.Scope{Namespaces: o.namespaces, AllNamespaces: o.all, Selector: o.selector, Ports: ports, ToolNamespace: g.toolNS}}

	byNode, err := cluster.Resolve(ctx, cs, r.scope)
	if err != nil {
		return err
	}
	if len(byNode) == 0 {
		return errors.New("no running pods match; nothing to observe")
	}
	id := newSessionID()
	sample := cluster.JobParams{Namespace: g.toolNS, Image: g.image, Session: id, Origin: origin(),
		Node: firstKey(byNode), CountStart: time.Now(), End: time.Now().Add(o.dur), Created: time.Now(),
		ServerEnd: time.Now().Add(o.dur), Pods: "{}", Budget: perNodeBudget}
	offset, problems, err := cluster.Preflight(ctx, cs, g.toolNS, &sample)
	if err != nil {
		return err
	}
	if len(problems) > 0 {
		return fmt.Errorf("preflight failed:\n  %s", strings.Join(problems, "\n  "))
	}
	tl := identity.New()
	fmt.Fprintln(stderr, "Watching Pods, Services, EndpointSlices, Nodes and node Leases…")
	r.watcher, err = cluster.NewWatcher(ctx, cs, tl, offset)
	if err != nil {
		return err
	}
	svcCIDRs, haveSvc := cluster.ServiceCIDRs(ctx, cs)
	cidrs, foldInProbe := r.watcher.ClusterCIDRs(svcCIDRs)
	if foldInProbe {
		var s []string
		for _, p := range cidrs {
			s = append(s, p.String())
		}
		r.cidrs = strings.Join(s, ",")
	}
	// A probe pod the node has no memory for is rejected by its kubelet
	// (OutOfmemory), so such nodes are skipped and said so in the plan.
	r.lowMemory = map[string]string{}
	nodes := slices.Sorted(maps.Keys(byNode))
	mem, err := cluster.FreeMemory(ctx, cs, nodes...)
	if err != nil {
		fmt.Fprintf(stderr, "Could not check the nodes' free memory (%v): a probe without room will be rejected.\n", err)
	}
	for n, m := range mem {
		if why := cluster.TooLittleMemory(m); why != "" {
			r.lowMemory[n] = why
		}
	}
	if len(r.lowMemory) == len(byNode) {
		return fmt.Errorf("no node of the observed pods has the %s of free memory a probe requests; free memory on them "+
			"and run again", cluster.Bytes(cluster.ProbeMemory()))
	}
	probed := len(byNode) - len(r.lowMemory)
	r.budget = perNodeBudget
	if probed*perNodeBudget > total {
		r.budget = total / probed
	}

	// The plan.
	fmt.Fprintf(stderr, "\nPlan for session %s:\n", id)
	fmt.Fprintf(stderr, "  observe %d pods on %d nodes for %s (from about %s after the Jobs start)\n", countPods(byNode), len(nodes), o.dur, startLead)
	fmt.Fprintf(stderr, "  create %d probe Jobs in namespace %s, image %s\n", probed, g.toolNS, g.image)
	for _, n := range nodes {
		if why, ok := r.lowMemory[n]; ok {
			fmt.Fprintf(stderr, "    %s (%d observed pods): skipped, %s\n", n, len(byNode[n]),
				strings.TrimPrefix(why, cluster.NotCovered))
			continue
		}
		fmt.Fprintf(stderr, "    %s (%d observed pods)\n", n, len(byNode[n]))
	}
	fmt.Fprintln(stderr, "  traffic metadata (peer addresses, ports, timings; no payload) of EVERY pod on those nodes leaves the nodes")
	if foldInProbe {
		fmt.Fprintln(stderr, "  peers outside the cluster are folded to \"external\" on the nodes")
	} else {
		reason := "the pod CIDRs are not in Node.spec.podCIDRs"
		if !haveSvc {
			reason = "the ServiceCIDR API is not served (Kubernetes < 1.33)"
		}
		fmt.Fprintf(stderr, "  raw external peer addresses leave the nodes (%s); they are folded in the CLI\n", reason)
	}
	fmt.Fprintf(stderr, "  log volume at most %s per minute in all (%s per node)\n", human(r.budget*probed), human(r.budget))
	if !o.yes {
		fmt.Fprint(stderr, "Proceed? [y/N] ")
		ans, _ := bufio.NewReader(stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
			return errors.New("not confirmed; nothing was created")
		}
	}

	// Session file.
	path := o.sessionFile
	if path == "" {
		path = "kd-" + id + ".kd"
	}
	r.sw, err = session.Create(path)
	if err != nil {
		return fmt.Errorf("session file: %w", err)
	}
	serverNow := time.Now().Add(offset)
	r.meta = &session.Meta{ID: id, Start: serverNow, CountStart: serverNow.Add(startLead),
		End: serverNow.Add(startLead + o.dur), Observed: map[string]bool{}, Nodes: map[string]string{}, Ports: ports}
	if !foldInProbe {
		r.meta.Notes = append(r.meta.Notes, "external peers were folded in the CLI; raw addresses left the nodes")
	}
	for _, pods := range byNode {
		for _, p := range pods {
			r.meta.Observed[string(p.UID)] = true
		}
	}

	// Skew: wait briefly for a Lease renewal of each node.
	waitSkews(ctx, r.watcher, nodes, 12*time.Second)

	sigCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	followCtx, cancelFollow := context.WithCancel(context.Background())
	defer cancelFollow()
	for _, n := range nodes {
		if why, ok := r.lowMemory[n]; ok {
			r.meta.Nodes[n] = why
			continue
		}
		r.startNode(sigCtx, followCtx, n, "ok")
	}
	fmt.Fprintf(stderr, "Observing until %s. Ctrl-C ends early.\n", r.meta.End.Add(-offset).Local().Format(time.TimeOnly))

	// Nodes where an observed pod appears later get a late probe.
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	deadline := time.NewTimer(time.Until(r.meta.End.Add(-offset)))
	defer deadline.Stop()
	interrupted := false
loop:
	for {
		select {
		case <-sigCtx.Done():
			interrupted = true
			break loop
		case <-deadline.C:
			break loop
		case <-tick.C:
			byNode, err := cluster.Resolve(sigCtx, cs, r.scope)
			if err != nil {
				continue
			}
			for n, pods := range byNode {
				r.mu.Lock()
				for _, p := range pods {
					r.meta.Observed[string(p.UID)] = true
				}
				_, has := r.jobs[n]
				_, skipped := r.lowMemory[n]
				r.mu.Unlock()
				if has || skipped || time.Until(r.meta.End.Add(-offset)) <= time.Minute {
					continue
				}
				// The same memory check as at the start, for this node.
				if m, err := cluster.FreeMemory(sigCtx, cs, n); err == nil {
					if why := cluster.TooLittleMemory(m[n]); why != "" {
						r.mu.Lock()
						r.lowMemory[n] = why
						r.meta.Nodes[n] = why
						r.mu.Unlock()
						fmt.Fprintf(stderr, "  %s: %s\n", n, why)
						continue
					}
				}
				r.startNode(sigCtx, followCtx, n, "started late")
			}
		}
	}
	if interrupted {
		fmt.Fprintln(stderr, "\nEnding early: deleting probe Jobs, waiting for their final summaries…")
		r.meta.End = time.Now().Add(offset)
		r.deleteJobs()
	} else {
		fmt.Fprintln(stderr, "Window over; waiting for the probes' final summaries…")
	}
	// A second Ctrl-C stops waiting for the final summaries; what has
	// arrived is still written and reported.
	again, stopAgain := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopAgain()
	done := make(chan struct{})
	go func() { r.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-again.Done():
		fmt.Fprintln(stderr, "Not waiting any longer; reporting what arrived.")
		cancelFollow()
		<-done
	case <-time.After(endGrace):
		cancelFollow()
		<-done
	}
	stopAgain()
	stop()
	r.mu.Lock()
	for n := range r.jobs {
		if r.badSchema[n] {
			continue
		}
		var st []string
		if r.meta.Nodes[n] != "ok" {
			st = append(st, r.meta.Nodes[n])
		}
		if !r.finals[n] && !strings.HasPrefix(r.meta.Nodes[n], cluster.NotCovered) {
			st = append(st, "no final summary: open requests unknown")
		}
		if g := r.gaps[n]; g > 0 {
			st = append(st, fmt.Sprintf("partial: %d lines lost from the log stream", g))
		}
		if b := r.budgetSteps[n]; b != nil {
			st = append(st, fmt.Sprintf("partial: byte budget at step %d (%s), %d histogram lines dropped, %d events not sent",
				b.Step, budgetStep(b.Step), b.DroppedHists, b.SampledEvents))
		}
		if len(st) > 0 {
			r.meta.Nodes[n] = strings.Join(st, "; ")
		}
	}
	r.mu.Unlock()
	// The watches stop before the timeline is written and read.
	r.watcher.Stop()
	r.meta.Skews = r.watcher.NodeSkews()
	if err := r.sw.Close(r.meta, tl); err != nil {
		fmt.Fprintln(stderr, "warning: session file:", err)
	} else {
		fmt.Fprintf(stderr, "Session file: %s (rebuild with: kubectl deadlines observe --from %s)\n\n", path, path)
	}
	opt.Observed = r.meta.Observed
	opt.Ports = r.scope.Ports
	r.mu.Lock()
	lines := r.lines
	r.mu.Unlock()
	return print(stdout, r.g.output, header(r.meta), analysis.Analyze(lines, tl, opt))
}

func (r *run) startNode(ctx, followCtx context.Context, node, status string) {
	if ctx.Err() != nil {
		return
	}
	skew, ok := r.watcher.Skew(node)
	if !ok {
		r.meta.Notes = append(r.meta.Notes, fmt.Sprintf("node %s: no Lease renewal seen; its clock is assumed in step", node))
	}
	pods, err := r.cs.CoreV1().Pods(metav1.NamespaceAll).List(ctx, metav1.ListOptions{FieldSelector: "spec.nodeName=" + node})
	if err != nil {
		r.setNode(node, cluster.NotCovered+err.Error())
		return
	}
	specs := map[string]probe.PodSpec{}
	for i := range pods.Items {
		p := &pods.Items[i]
		if p.Spec.HostNetwork || p.Status.Phase != corev1.PodRunning {
			continue
		}
		s := probe.PodSpec{Ports: cluster.ListeningPorts(p, nil)}
		if !r.scope.InScope(p, func(l map[string]string) bool { return r.sel.Matches(labels.Set(l)) }) {
			s.Out = true
		}
		specs[string(p.UID)] = s
	}
	podsJSON, _ := json.Marshal(specs)
	serverNow := time.Now().Add(r.watcher.ServerOffset)
	countStart := r.meta.CountStart
	if status != "ok" {
		countStart = serverNow.Add(startLead)
	}
	jp := cluster.JobParams{Namespace: r.g.toolNS, Image: r.g.image, Session: r.meta.ID, Origin: origin(), Node: node,
		CountStart: countStart.Add(skew), End: r.meta.End.Add(skew), Created: serverNow, ServerEnd: r.meta.End,
		Pods: string(podsJSON), CIDRs: r.cidrs, Budget: r.budget}
	job := cluster.ProbeJob(jp)
	if _, err := r.cs.BatchV1().Jobs(r.g.toolNS).Create(ctx, job, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
		r.setNode(node, cluster.NotCovered+"create Job: "+err.Error())
		return
	}
	r.mu.Lock()
	r.jobs[node] = job.Name
	r.meta.Nodes[node] = status
	r.mu.Unlock()
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		err := cluster.Follow(followCtx, r.cs, r.g.toolNS, job.Name, func(l *wire.Line) { r.add(node, skew, l) },
			func(s string) {
				fmt.Fprintf(r.stderr, "  %s: %s\n", node, s)
				if strings.HasPrefix(s, cluster.NotCovered) {
					r.mu.Lock()
					r.meta.Nodes[node] = s // the report says why, not only that no summary came
					r.mu.Unlock()
				}
			})
		if err != nil && !errors.Is(err, context.Canceled) {
			fmt.Fprintf(r.stderr, "  %s: %v\n", node, err)
		}
	}()
}

func (r *run) setNode(node, status string) {
	r.mu.Lock()
	r.meta.Nodes[node] = status
	r.mu.Unlock()
	fmt.Fprintf(r.stderr, "  %s: %s\n", node, status)
}

// add takes one complete probe line: node times are moved to API-server time.
func (r *run) add(node string, skew time.Duration, l *wire.Line) {
	l.Node = node
	r.mu.Lock()
	if l.Type == "header" && l.Schema != wire.Schema {
		r.badSchema[node] = true
		r.meta.Nodes[node] = fmt.Sprintf(cluster.NotCovered+"the probe writes wire schema %d, this CLI reads %d (use a matching --image)",
			l.Schema, wire.Schema)
	}
	bad := r.badSchema[node]
	r.mu.Unlock()
	if bad {
		return
	}
	sk := int64(skew)
	l.Wall -= sk
	if l.Since != 0 {
		l.Since -= sk
	}
	for i := range l.Events {
		e := &l.Events[i]
		e.T -= sk
		if e.Start != 0 {
			e.Start -= sk
		}
	}
	if l.Error != "" {
		fmt.Fprintf(r.stderr, "  %s: probe: %s\n", node, l.Error)
	}
	if l.Type == "header" && l.NoIovecPeeks != "" {
		fmt.Fprintf(r.stderr, "  %s: this kernel's verifier refused iovec peeks: connections that send or read through an "+
			"iovec (writev, sendmsg) stay \"unknown\"\n", node)
	}
	r.mu.Lock()
	if b := l.Budget; b != nil && b.Step > 0 {
		r.budgetSteps[node] = b
	}
	if r.lastSeq[node] != 0 && l.Seq > r.lastSeq[node]+1 {
		r.gaps[node] += l.Seq - r.lastSeq[node] - 1
	}
	if l.Seq > r.lastSeq[node] {
		r.lastSeq[node] = l.Seq
	}
	r.mu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, *l)
	if l.Type == "final" {
		r.finals[node] = true
	}
	if err := r.sw.Line(l); err == nil {
		_ = r.sw.Flush()
	}
}

func (r *run) deleteJobs() {
	bg := metav1.DeletePropagationBackground
	r.mu.Lock()
	names := make([]string, 0, len(r.jobs))
	for _, j := range r.jobs {
		names = append(names, j)
	}
	r.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, j := range names {
		err := r.cs.BatchV1().Jobs(r.g.toolNS).Delete(ctx, j, metav1.DeleteOptions{PropagationPolicy: &bg})
		if err != nil && !apierrors.IsNotFound(err) {
			fmt.Fprintf(r.stderr, "  delete Job %s: %v (run: kubectl deadlines cleanup --session %s)\n", j, err, r.meta.ID)
		}
	}
}

func budgetStep(s int) string {
	switch s {
	case 1:
		return "30 s histogram period"
	case 2:
		return "callee histograms merged over callers"
	default:
		return "histogram lines dropped"
	}
}

func waitSkews(ctx context.Context, w *cluster.Watcher, nodes []string, max time.Duration) {
	end := time.Now().Add(max)
	for time.Now().Before(end) && ctx.Err() == nil {
		all := true
		for _, n := range nodes {
			if _, ok := w.Skew(n); !ok {
				all = false
			}
		}
		if all {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func firstKey(m map[string][]*corev1.Pod) string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks[0]
}

func countPods(m map[string][]*corev1.Pod) int {
	n := 0
	for _, p := range m {
		n += len(p)
	}
	return n
}

func human(b int) string {
	switch {
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.0f KiB", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}
