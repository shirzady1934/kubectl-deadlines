// SPDX-License-Identifier: GPL-3.0-or-later

// Package report prints the analysis as a table, JSON or Graphviz dot.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/shirzady1934/kubectl-deadlines/internal/analysis"
)

// Header is what the report states about the session itself.
type Header struct {
	Session string            `json:"session"`
	Start   time.Time         `json:"start"`
	End     time.Time         `json:"end"`
	Nodes   map[string]string `json:"nodes"`
	Notes   []string          `json:"notes,omitempty"`
	// Width is the terminal's width for Table (0: no limit).
	Width int `json:"-"`
}

type doc struct {
	Header
	*analysis.Report
}

// JSON writes the report as one JSON document.
func JSON(w io.Writer, h Header, r *analysis.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc{h, r})
}

func pct(f float64) string { return fmt.Sprintf("%.1f%%", 100*f) }

// count is n with thousands separators: 18,234.
func count(n uint64) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func dur(d analysis.Dur) string {
	t := time.Duration(d)
	switch {
	case t >= time.Second:
		return fmt.Sprintf("%.2fs", t.Seconds())
	case t >= time.Millisecond:
		return fmt.Sprintf("%.1fms", float64(t)/float64(time.Millisecond))
	default:
		return t.String()
	}
}

// Table writes the human report: boxed tables, at most h.Width characters wide
// when h.Width > 0 (long cells wrap inside their column).
func Table(w io.Writer, h Header, r *analysis.Report) error {
	// The end's date is shown when it is not the start's (a session over midnight).
	end := h.End.UTC().Format("15:04:05")
	if h.End.UTC().YearDay() != h.Start.UTC().YearDay() || h.End.UTC().Year() != h.Start.UTC().Year() {
		end = h.End.UTC().Format("2006-01-02 15:04:05")
	}
	fmt.Fprintf(w, "Session %s, %s to %s UTC (%s)\n\n", h.Session, h.Start.UTC().Format("2006-01-02 15:04:05"), end,
		h.End.Sub(h.Start).Round(time.Second))
	var nodes [][]string
	for _, n := range slices.Sorted(maps.Keys(h.Nodes)) {
		if s := h.Nodes[n]; s != "ok" {
			nodes = append(nodes, []string{n, s})
		}
	}
	if len(nodes) > 0 {
		fmt.Fprintf(w, "Nodes not fully covered (%d of %d):\n", len(nodes), len(h.Nodes))
		box(w, []column{{head: "NODE"}, {head: "STATUS", wrap: true}}, nodes, h.Width, false)
		fmt.Fprintln(w)
	}
	for _, n := range append(append([]string{}, h.Notes...), r.Notes...) {
		fmt.Fprintf(w, "Note: %s\n", n)
	}
	if len(h.Notes)+len(r.Notes) > 0 {
		fmt.Fprintln(w)
	}

	findings(w, h, r)

	var rows [][]string
	notes := footnotes{}
	folded := 0
	floor := 0 // the edge column keeps its longest caller name on one line (up to 40)
	for _, e := range r.Edges {
		if unmeasured(e) {
			folded++
			continue
		}
		// The caller on one line, the callee under it, then the notes.
		edge := e.Key.Caller + "\n→ " + fmt.Sprintf("%s:%d", e.Key.Callee, e.Key.Port)
		if e.Sides != "both" {
			edge += "\n(seen at the " + strings.TrimSuffix(e.Sides, " only") + " only)"
		}
		var marks []string
		for _, n := range e.Notes {
			marks = append(marks, notes.mark(n))
		}
		if len(marks) > 0 {
			edge += " " + strings.Join(marks, " ")
		}
		p50, p99 := "—", "—"
		if e.P50 > 0 {
			p50, p99 = dur(e.P50), dur(e.P99)
		}
		rows = append(rows, []string{edge, count(e.Requests), p50, p99, count(e.Abandons),
			timeoutCell(e, &notes), leftCell(e, &notes), inversionCell(e, &notes)})
		floor = max(floor, min(width(e.Key.Caller), 40))
	}
	if len(rows) > 0 {
		fmt.Fprintln(w, "Edges:")
		box(w, []column{{head: "CALLER → CALLEE", wrap: true, floor: floor}, {head: "REQUESTS", right: true},
			{head: "P50", right: true}, {head: "P99", right: true}, {head: "ABANDONED", right: true},
			{head: "TIMEOUT", wrap: true}, {head: "CALLER LEFT", wrap: true}, {head: "INVERSION", wrap: true}},
			rows, h.Width, false)
		for i, n := range notes.texts {
			fmt.Fprintf(w, "  [%d] %s\n", i+1, n)
		}
	}
	if folded > 0 {
		fmt.Fprintf(w, "  %d more edges had nothing measured: only connections of unknown protocol, most opened before the probe "+
			"started (-o json lists them).\n", folded)
	}
	if len(r.Coverage) > 0 {
		fmt.Fprintln(w, "\nCoverage (every counter: -o json):")
		box(w, []column{{head: "WHAT", wrap: true}, {head: "COUNT", right: true}}, coverageRows(r.Coverage), h.Width, false)
	}
	return nil
}

// findings writes the findings, each in its own box, or "No findings.".
func findings(w io.Writer, h Header, r *analysis.Report) {
	type finding struct{ title, edge, detail, fix string }
	var fs []finding
	for _, e := range r.Edges {
		for _, inv := range e.Inversions {
			if inv.Verdict == analysis.Inversion {
				fs = append(fs, finding{"TIMEOUT INVERSION", e.Key.String(),
					fmt.Sprintf("the caller gives up at %s; %s of its requests still run past t*=%s on the callee "+
						"(95%% CI %s–%s, %d known, %d censored)",
						dur(inv.T), pct(inv.Surv), dur(inv.TStar), pct(inv.Lo), pct(inv.Hi), inv.N, inv.Censored),
					"raise the caller's timeout above the callee's tail, or cut the tail"})
			}
		}
		if lf := e.CallerLeft; lf != nil && lf.Verdict == analysis.KeepsWorking {
			atLeast := ""
			if lf.AtLeast {
				atLeast = "≥ "
			}
			fs = append(fs, finding{"WASTED WORK", e.Key.String(),
				fmt.Sprintf("%s of requests outlive their caller (%d); the callee's first reaction comes a median %s%s "+
					"after the caller left (responded %s, closed %s, still open %s)",
					pct(lf.Share), lf.N, atLeast, dur(lf.Median), pct(lf.Responded), pct(lf.Closed), pct(lf.Open)),
				"stop work when the caller disconnects; propagate deadlines"})
		}
	}
	for _, b := range r.Budget {
		fs = append(fs, finding{"BUDGET VIOLATION (" + string(b.Verdict) + ")", b.Inbound.String() + "  then  " + b.Outbound.String(),
			fmt.Sprintf("%s waits %s for its caller, but its own call waits %s", b.Inbound.Callee, dur(b.TIn), dur(b.TOut)),
			"keep each hop's timeout below its caller's, or propagate the deadline"})
	}
	if len(fs) == 0 {
		fmt.Fprintln(w, "No findings.")
		fmt.Fprintln(w)
		return
	}
	fmt.Fprintf(w, "Findings (%d):\n", len(fs))
	// One width for every finding's box, so they stack evenly; long text wraps.
	wd := 100
	if h.Width > 0 {
		wd = min(wd, h.Width)
	}
	for _, f := range fs {
		box(w, []column{{head: f.title, wrap: true}}, [][]string{{f.edge}, {f.detail}, {"Fix: " + f.fix}}, wd, true)
	}
	fmt.Fprintln(w)
}

// footnotes numbers the notes of the edge table, the same text once.
type footnotes struct {
	texts []string
	index map[string]int
}

func (f *footnotes) mark(text string) string {
	if f.index == nil {
		f.index = map[string]int{}
	}
	i, ok := f.index[text]
	if !ok {
		f.texts = append(f.texts, text)
		i = len(f.texts)
		f.index[text] = i
	}
	return fmt.Sprintf("[%d]", i)
}

// timeoutCell is an edge's inferred timeouts, or in a few words why there are
// none (analysis.EdgeReport.TimeoutNote says it in a sentence, in -o json).
func timeoutCell(e analysis.EdgeReport, notes *footnotes) string {
	if len(e.Timeouts) > 0 {
		var ts []string
		for _, m := range e.Timeouts {
			ts = append(ts, fmt.Sprintf("%s (%s)", dur(m.T), pct(m.Share)))
		}
		s := strings.Join(ts, ", ")
		if e.Propagated >= 0.5 {
			s += " " + notes.mark("abandonments follow the caller's own callers leaving (cancellation propagated)")
		}
		return s
	}
	switch e.TimeoutWhy {
	case "":
		return "—"
	case analysis.WhyNoneSeen:
		return "none seen (longest " + dur(e.LongestCompleted) + ")"
	case analysis.WhyTooFewAbandons:
		return fmt.Sprintf("too few abandons (%d)", e.Abandons)
	case analysis.WhyUnknownProtocol:
		return "unknown protocol"
	case analysis.WhyNoRequests:
		return "no completed requests"
	case analysis.WhyVaried:
		return "varied (no single timeout)"
	case analysis.WhyNotCovered:
		return "not covered"
	}
	return e.TimeoutNote
}

// leftCell is what the callee does when its caller leaves.
func leftCell(e analysis.EdgeReport, notes *footnotes) string {
	lf := e.CallerLeft
	if lf == nil {
		return "—"
	}
	v := map[analysis.Verdict]string{
		analysis.KeepsWorking:   "keeps working",
		analysis.Stops:          "stops",
		analysis.AppNotObserved: "proxy closes; app not seen",
	}[lf.Verdict]
	if v == "" {
		v = string(lf.Verdict)
	}
	s := fmt.Sprintf("%s: %s", pct(lf.Share), v)
	if lf.Sampled != "" {
		s += " " + notes.mark(lf.Sampled)
	}
	return s
}

// inversionCell is the edge's inversion verdicts.
func inversionCell(e analysis.EdgeReport, notes *footnotes) string {
	if len(e.Inversions) == 0 {
		return "—"
	}
	var vs []string
	for _, i := range e.Inversions {
		v := map[analysis.Verdict]string{analysis.Inversion: "INVERSION", analysis.NoInversion: "no",
			analysis.InsufficientData: "too little data"}[i.Verdict]
		if v == "" {
			v = string(i.Verdict)
		}
		if i.Pooled != "" {
			v += " " + notes.mark(i.Pooled)
		}
		vs = append(vs, v)
	}
	return strings.Join(vs, "; ")
}

// coverageRows says in words what the probes covered; the counters not named
// here (protocol details) are in -o json.
func coverageRows(c map[string]uint64) [][]string {
	var rows [][]string
	add := func(what string, n uint64) {
		if n > 0 {
			rows = append(rows, []string{what, count(n)})
		}
	}
	add("requests measured", c["requests"])
	add("requests abandoned by their caller", c["abandonments"])
	add("requests that failed (reset or closed by the callee)", c["failures"])
	add("connections seen", c["sockets_client"]+c["sockets_server"])
	add("  plain HTTP/1.x", c["proto_plain"])
	add("  TLS", c["proto_tls"])
	add("  not covered: HTTP/2, gRPC or a mesh tunnel", c["not_covered_h2"]+c["not_covered_h2_selection_encrypted"]+
		c["not_covered_h2_selection_not_seen"]+c["not_covered_mesh"]+c["not_covered_tls_alpn_not_parsed"])
	add("  protocol unknown", c["proto_unknown"])
	add("  open before the probe started", c["adopted"])
	add("    of them decided as HTTP/1.x", c["adopted_http1"])
	add("  left out: loopback or within one pod", c["ignored"])
	add("not tracked: the probe's socket limit", c["untracked"])
	add("lost: events the probe could not send", c["ring_buffer_drops"])
	add("lost: peers beyond the probe's table, folded together", c["histogram_overflow"])
	return rows
}

// unmeasured is an edge seen only on connections whose protocol is unknown,
// with nothing to report.
func unmeasured(e analysis.EdgeReport) bool {
	return e.Requests == 0 && e.Abandons == 0 && len(e.Timeouts) == 0 && e.CallerLeft == nil && len(e.Inversions) == 0 &&
		len(e.Failures) == 0
}

func quote(s string) string { return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"` }

// Dot writes the edge graph. Findings use blue (inversion), orange (wasted
// work) and dashed lines (budget), never red against green.
func Dot(w io.Writer, h Header, r *analysis.Report) error {
	fmt.Fprintf(w, "digraph deadlines {\n  label=%s;\n  rankdir=LR;\n  node [shape=box];\n", quote("session "+h.Session))
	for _, e := range r.Edges {
		if unmeasured(e) {
			continue
		}
		attrs := []string{}
		label := fmt.Sprintf(":%d", e.Key.Port)
		if len(e.Timeouts) > 0 {
			label += " T=" + dur(e.Timeouts[0].T)
		}
		color := "gray40"
		for _, i := range e.Inversions {
			if i.Verdict == analysis.Inversion {
				color = "blue"
				label += " INVERSION"
			}
		}
		if e.CallerLeft != nil && e.CallerLeft.Verdict == analysis.KeepsWorking {
			if color == "gray40" {
				color = "darkorange"
			}
			label += " wasted work"
		}
		attrs = append(attrs, "label="+quote(label), "color="+color)
		fmt.Fprintf(w, "  %s -> %s [%s];\n", quote(e.Key.Caller), quote(e.Key.Callee), strings.Join(attrs, ", "))
	}
	for _, b := range r.Budget {
		fmt.Fprintf(w, "  %s -> %s [style=dashed, color=darkorange, label=%s];\n", quote(b.Inbound.Caller), quote(b.Outbound.Callee),
			quote("budget "+dur(b.TIn)+" < "+dur(b.TOut)))
	}
	_, err := fmt.Fprintln(w, "}")
	return err
}
