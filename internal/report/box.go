// SPDX-License-Identifier: GPL-3.0-or-later

package report

import (
	"io"
	"strings"
	"unicode/utf8"
)

// column is one column of a boxed table.
type column struct {
	head  string
	right bool // align right (numbers)
	wrap  bool // may wrap onto more lines when the table is too wide
	floor int  // narrowest it is made when wrapping (0: its header, or 12)
}

// width is the number of characters s takes on a terminal. Names, numbers,
// "→", "µ" and "—" are one cell each.
func width(s string) int { return utf8.RuneCountInString(s) }

// box writes rows as a table drawn with box characters. maxWidth > 0 limits
// the whole table: the widest wrapping columns are narrowed and their cells
// wrapped at spaces (or cut when a word is longer than the column). With
// exact, the table is maxWidth wide, its last column taking the room.
func box(w io.Writer, cols []column, rows [][]string, maxWidth int, exact bool) {
	ws := make([]int, len(cols))
	for i, c := range cols {
		ws[i] = width(c.head)
		for _, r := range rows {
			for _, l := range strings.Split(r[i], "\n") {
				ws[i] = max(ws[i], width(l))
			}
		}
	}
	if exact {
		used := 1
		for _, wd := range ws[:len(ws)-1] {
			used += wd + 3
		}
		ws[len(ws)-1] = max(width(cols[len(cols)-1].head), maxWidth-used-3)
	} else if maxWidth > 0 {
		narrow(cols, ws, maxWidth)
	}
	// Rows of several lines are kept apart by a rule.
	multiline := false
	for _, r := range rows {
		for i, c := range r {
			multiline = multiline || len(wrapCell(c, ws[i])) > 1
		}
	}
	line := func(l, m, r string) {
		var b strings.Builder
		b.WriteString(l)
		for i, wd := range ws {
			if i > 0 {
				b.WriteString(m)
			}
			b.WriteString(strings.Repeat("─", wd+2))
		}
		b.WriteString(r + "\n")
		io.WriteString(w, b.String())
	}
	row := func(cells []string) {
		wrapped := make([][]string, len(cols))
		n := 1
		for i, c := range cells {
			wrapped[i] = wrapCell(c, ws[i])
			n = max(n, len(wrapped[i]))
		}
		for l := 0; l < n; l++ {
			var b strings.Builder
			b.WriteString("│")
			for i := range cols {
				s := ""
				if l < len(wrapped[i]) {
					s = wrapped[i][l]
				}
				pad := strings.Repeat(" ", ws[i]-width(s))
				if cols[i].right {
					s = pad + s
				} else {
					s += pad
				}
				b.WriteString(" " + s + " │")
			}
			b.WriteString("\n")
			io.WriteString(w, b.String())
		}
	}
	heads := make([]string, len(cols))
	for i, c := range cols {
		heads[i] = c.head
	}
	line("┌", "┬", "┐")
	row(heads)
	line("├", "┼", "┤")
	for i, r := range rows {
		if i > 0 && multiline {
			line("├", "┼", "┤")
		}
		row(r)
	}
	line("└", "┴", "┘")
}

// narrow shrinks the widest wrapping columns until the table fits maxWidth,
// keeping each at least as wide as its header, its floor and 12 characters.
func narrow(cols []column, ws []int, maxWidth int) {
	total := func() int {
		t := 1
		for _, wd := range ws {
			t += wd + 3
		}
		return t
	}
	for total() > maxWidth {
		widest := -1
		for i, c := range cols {
			floor := max(width(c.head), 12, c.floor)
			if c.wrap && ws[i] > floor && (widest < 0 || ws[i] > ws[widest]) {
				widest = i
			}
		}
		if widest < 0 {
			return // nothing left to narrow: the terminal wraps the rest
		}
		ws[widest]--
	}
}

// wrapCell splits s into lines of at most wd characters: at its newlines, then
// at spaces, then after a "/" in a word too long for the column, and only then
// inside a word.
func wrapCell(s string, wd int) []string {
	var lines []string
	for _, para := range strings.Split(s, "\n") {
		lines = append(lines, wrapLine(para, wd)...)
	}
	return lines
}

func wrapLine(s string, wd int) []string {
	if width(s) <= wd {
		return []string{s}
	}
	var lines []string
	cur := ""
	// An arrow stays with the name after it.
	var words []string
	for word := range strings.FieldsSeq(s) {
		if n := len(words); n > 0 && words[n-1] == "→" {
			words[n-1] += " " + word
			continue
		}
		words = append(words, word)
	}
	for _, word := range words {
		for width(word) > wd {
			if cur != "" {
				lines = append(lines, cur)
				cur = ""
			}
			r := []rune(word)
			cut := wd
			if j := strings.LastIndex(string(r[:wd]), "/"); j > 0 {
				cut = width(string(r[:wd])[:j+1])
			}
			lines = append(lines, string(r[:cut]))
			word = string(r[cut:])
		}
		switch {
		case cur == "":
			cur = word
		case width(cur)+1+width(word) <= wd:
			cur += " " + word
		default:
			lines = append(lines, cur)
			cur = word
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}
