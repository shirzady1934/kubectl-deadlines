// SPDX-License-Identifier: GPL-3.0-or-later

// Package report prints the analysis as a table, JSON or Graphviz dot.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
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

// Table writes the human report.
func Table(w io.Writer, h Header, r *analysis.Report) error {
	fmt.Fprintf(w, "Session %s, %s to %s (%s)\n", h.Session, h.Start.Format(time.RFC3339), h.End.Format(time.RFC3339),
		h.End.Sub(h.Start).Round(time.Second))
	var nodes []string
	for n := range h.Nodes {
		nodes = append(nodes, n)
	}
	sort.Strings(nodes)
	for _, n := range nodes {
		if s := h.Nodes[n]; s != "ok" {
			fmt.Fprintf(w, "  node %s: %s\n", n, s)
		}
	}
	for _, n := range append(append([]string{}, h.Notes...), r.Notes...) {
		fmt.Fprintf(w, "  note: %s\n", n)
	}
	fmt.Fprintln(w)

	var findings []string
	for _, e := range r.Edges {
		for _, inv := range e.Inversions {
			if inv.Verdict == analysis.Inversion {
				findings = append(findings, fmt.Sprintf("[!] TIMEOUT INVERSION  %s\n      caller gives up at %s; %s of this caller's requests still run past t*=%s on the callee (95%% CI %s–%s, %d known, %d censored)\n      fix: raise the caller's timeout above the callee's tail, or cut the tail",
					e.Key, dur(inv.T), pct(inv.Surv), dur(inv.TStar), pct(inv.Lo), pct(inv.Hi), inv.N, inv.Censored))
			}
		}
		if lf := e.CallerLeft; lf != nil && lf.Verdict == analysis.KeepsWorking {
			findings = append(findings, fmt.Sprintf("[!] WASTED WORK  %s\n      %s of requests outlive their caller (%d); callee's first reaction a median %s%s after the caller left (responded %s, closed %s, open %s)\n      fix: stop work when the caller disconnects; propagate deadlines",
				e.Key, pct(lf.Share), lf.N, map[bool]string{true: "≥ ", false: ""}[lf.AtLeast], dur(lf.Median),
				pct(lf.Responded), pct(lf.Closed), pct(lf.Open)))
		}
	}
	for _, b := range r.Budget {
		findings = append(findings, fmt.Sprintf("[?] BUDGET VIOLATION (%s)  %s waits %s, but its own call %s waits %s\n      fix: keep each hop's timeout below its caller's, or propagate the deadline",
			b.Verdict, b.Inbound, dur(b.TIn), b.Outbound, dur(b.TOut)))
	}
	if len(findings) == 0 {
		fmt.Fprintln(w, "No findings.")
	} else {
		fmt.Fprintln(w, "Findings:")
		for _, f := range findings {
			fmt.Fprintln(w, "  "+strings.ReplaceAll(f, "\n", "\n  "))
		}
	}
	fmt.Fprintln(w)

	tw := tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "EDGE\tSEEN FROM\tREQUESTS\tP50\tP99\tABANDONED\tTIMEOUT\tCALLER LEFT\tINVERSION")
	folded := 0
	for _, e := range r.Edges {
		if unmeasured(e) {
			folded++
			continue
		}
		to := e.TimeoutNote
		if len(e.Timeouts) > 0 {
			var ts []string
			for _, m := range e.Timeouts {
				t := fmt.Sprintf("%s (%s)", dur(m.T), pct(m.Share))
				if e.Propagated >= 0.5 {
					t += " propagated from its callers"
				}
				ts = append(ts, t)
			}
			to = strings.Join(ts, ", ")
		}
		left := "-"
		if lf := e.CallerLeft; lf != nil {
			left = fmt.Sprintf("%s, %s", pct(lf.Share), lf.Verdict)
			if lf.Sampled != "" {
				left += " (" + lf.Sampled + ")"
			}
		}
		inv := "-"
		if len(e.Inversions) > 0 {
			var vs []string
			for _, i := range e.Inversions {
				s := string(i.Verdict)
				if i.Pooled != "" {
					s += " (" + i.Pooled + ")"
				}
				vs = append(vs, s)
			}
			inv = strings.Join(vs, "; ")
		}
		p50, p99 := "-", "-"
		if e.P50 > 0 {
			p50, p99 = dur(e.P50), dur(e.P99)
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%d\t%s\t%s\t%s\n", e.Key, e.Sides, e.Requests, p50, p99, e.Abandons, to, left, inv)
		for _, n := range e.Notes {
			fmt.Fprintf(tw, "  ↳ %s\t\t\t\t\t\t\t\t\n", n)
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if folded > 0 {
		fmt.Fprintf(w, "(%d more edges with nothing measured: only connections of unknown protocol, most opened before the probe started; -o json lists them)\n", folded)
	}
	if len(r.Coverage) > 0 {
		fmt.Fprintln(w, "\nCoverage:")
		var keys []string
		for k := range r.Coverage {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(w, "  %-36s %d\n", k, r.Coverage[k])
		}
	}
	return nil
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
