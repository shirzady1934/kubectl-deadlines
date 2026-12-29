// SPDX-License-Identifier: GPL-3.0-or-later

package session

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shirzady1934/kubectl-deadlines/internal/identity"
	"github.com/shirzady1934/kubectl-deadlines/internal/wire"
)

func TestRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.kd")
	w, err := Create(p)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := w.Line(&wire.Line{Type: "delta", Seq: uint64(i), Node: "n1"}); err != nil {
			t.Fatal(err)
		}
	}
	tl := identity.New()
	tl.Assign("10.0.0.1", identity.Owner{Kind: identity.KindPod, Name: "a"}, time.Unix(1, 0))
	if err := w.Close(&Meta{ID: "abc", Observed: map[string]bool{"u": true}}, tl); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	f, _ := os.Open(p)
	defer f.Close()
	s, err := Read(f)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Lines) != 3 || s.Meta.ID != "abc" || s.Timeline.Lookup("10.0.0.1", time.Unix(5, 0)).Name != "a" {
		t.Fatalf("%+v", s)
	}
}

func TestCutShort(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.kd")
	w, _ := Create(p)
	_ = w.Line(&wire.Line{Type: "delta", Seq: 1})
	_ = w.Flush()
	f, _ := os.Open(p)
	defer f.Close()
	s, err := Read(f)
	if err == nil || len(s.Lines) != 1 {
		t.Fatalf("err %v lines %d", err, len(s.Lines))
	}
}
