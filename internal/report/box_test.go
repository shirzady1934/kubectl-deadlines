// SPDX-License-Identifier: GPL-3.0-or-later

package report

import (
	"strings"
	"testing"
	"time"

	"github.com/shirzady1934/kubectl-deadlines/internal/analysis"
)

func TestBoxAligns(t *testing.T) {
	cols := []column{{head: "CALLER → CALLEE", wrap: true}, {head: "P50", right: true}, {head: "TIMEOUT", wrap: true}}
	rows := [][]string{
		{"shop/Deployment/checkout\n→ shop/svc/payments:80", "120µs", "none seen (longest 2.8ms)"},
		{"a\n→ b:1", "1.0s", "—"},
	}
	// 40 is below what the columns' floors allow: the table keeps them, aligned.
	for _, c := range []struct {
		maxWidth int
		exact    bool
	}{{0, false}, {40, false}, {50, false}, {60, false}, {70, true}} {
		maxWidth := c.maxWidth
		var b strings.Builder
		box(&b, cols, rows, maxWidth, c.exact)
		lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
		wd := width(lines[0])
		for _, l := range lines {
			if width(l) != wd {
				t.Fatalf("maxWidth %d: line %q is %d wide, the first %d:\n%s", maxWidth, l, width(l), wd, b.String())
			}
		}
		if !c.exact && maxWidth >= 50 && wd > maxWidth {
			t.Errorf("maxWidth %d: table is %d wide:\n%s", maxWidth, wd, b.String())
		}
		if c.exact && wd != maxWidth {
			t.Errorf("exact %d: table is %d wide", maxWidth, wd)
		}
	}
}

func TestWrapCell(t *testing.T) {
	for _, c := range []struct {
		in   string
		wd   int
		want []string
	}{
		{"short", 10, []string{"short"}},
		{"two words here", 9, []string{"two words", "here"}},
		{"shop/Deployment/checkout", 12, []string{"shop/", "Deployment/", "checkout"}},
		{"shop/Deployment/checkout", 16, []string{"shop/Deployment/", "checkout"}},
		{"→ shop/svc/payments:80", 12, []string{"→ shop/svc/", "payments:80"}},
		{"abcdefghij", 4, []string{"abcd", "efgh", "ij"}},
		{"line one\n→ two", 20, []string{"line one", "→ two"}},
	} {
		got := wrapCell(c.in, c.wd)
		if strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("wrapCell(%q, %d) = %q, want %q", c.in, c.wd, got, c.want)
		}
		for _, l := range got {
			if width(l) > c.wd {
				t.Errorf("wrapCell(%q, %d): line %q is wider than %d", c.in, c.wd, l, c.wd)
			}
		}
	}
}

func TestCount(t *testing.T) {
	for n, want := range map[uint64]string{0: "0", 999: "999", 1000: "1,000", 248172: "248,172", 1234567: "1,234,567"} {
		if got := count(n); got != want {
			t.Errorf("count(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestTimeoutCell(t *testing.T) {
	var notes footnotes
	for _, c := range []struct {
		e    analysis.EdgeReport
		want string
	}{
		{analysis.EdgeReport{Timeouts: []analysis.ModeJSON{{T: analysis.Dur(time.Second), Share: 0.963}}}, "1.00s (96.3%)"},
		{analysis.EdgeReport{TimeoutWhy: analysis.WhyNoneSeen, LongestCompleted: analysis.Dur(2816 * time.Microsecond)},
			"none seen (longest 2.8ms)"},
		{analysis.EdgeReport{TimeoutWhy: analysis.WhyTooFewAbandons, Abandons: 8}, "too few abandons (8)"},
		{analysis.EdgeReport{TimeoutWhy: analysis.WhyNotCovered, TimeoutNote: "not covered"}, "not covered"},
		{analysis.EdgeReport{TimeoutWhy: "new_reason", TimeoutNote: "a sentence"}, "a sentence"},
		{analysis.EdgeReport{}, "—"},
	} {
		if got := timeoutCell(c.e, &notes); got != c.want {
			t.Errorf("timeoutCell(%+v) = %q, want %q", c.e, got, c.want)
		}
	}
}
