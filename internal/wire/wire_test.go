// SPDX-License-Identifier: GPL-3.0-or-later

package wire

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/shirzady1934/kubectl-deadlines/internal/hist"
)

func bigLine() Line {
	l := Line{Type: "delta", Seq: 7, Wall: 1}
	for i := 0; i < 300; i++ {
		var s hist.Sparse
		for b := 0; b < 40; b++ {
			s = append(s, [2]uint64{uint64(b), uint64(i + b)})
		}
		l.Hists = append(l.Hists, Hist{CG: uint64(i), Addr: fmt.Sprintf("10.0.%d.%d", i/256, i%256), Port: 8080, B: s})
	}
	for i := 0; i < 50; i++ {
		l.Events = append(l.Events, Event{Type: EvClientAbandon, CG: 1, Addr: "10.1.1.1", Port: 80, T: int64(i), D: 1e9})
	}
	return l
}

func TestEncodeSplitsAndReassembles(t *testing.T) {
	l := bigLine()
	lines, err := Encode(l)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) < 2 {
		t.Fatalf("expected a split, got %d line(s)", len(lines))
	}
	a := NewAssembler()
	var got *Line
	// Deliver in reverse order and twice (a reconnect replays lines).
	for round := 0; round < 2; round++ {
		for i := len(lines) - 1; i >= 0; i-- {
			if len(lines[i]) > MaxLine {
				t.Fatalf("line %d is %d bytes", i, len(lines[i]))
			}
			var p Line
			if err := json.Unmarshal(lines[i], &p); err != nil {
				t.Fatal(err)
			}
			if w, ok := a.Add(&p); ok {
				if got != nil {
					t.Fatal("line delivered twice")
				}
				got = w
			}
		}
	}
	if got == nil || len(got.Hists) != len(l.Hists) || len(got.Events) != len(l.Events) {
		t.Fatalf("reassembled %+v", got)
	}
}

func TestMissingPartIsCounted(t *testing.T) {
	lines, err := Encode(bigLine())
	if err != nil {
		t.Fatal(err)
	}
	a := NewAssembler()
	for i := 1; i < len(lines); i++ {
		var p Line
		_ = json.Unmarshal(lines[i], &p)
		if _, ok := a.Add(&p); ok {
			t.Fatal("completed without part 0")
		}
	}
	if a.Flush() != 1 || a.Missing != 1 {
		t.Fatal("missing part not counted")
	}
}

func TestAddrString(t *testing.T) {
	var a [16]byte
	a[10], a[11], a[12], a[13], a[14], a[15] = 0xff, 0xff, 10, 0, 0, 7
	if s := AddrString(a); s != "10.0.0.7" {
		t.Errorf("got %s", s)
	}
	for i := range a {
		a[i] = 0xff
	}
	if AddrString(a) != "other" {
		t.Error("other peers key")
	}
}
