// SPDX-License-Identifier: GPL-3.0-or-later

// Package session reads and writes the local session file: everything
// `observe --from` needs to rebuild a report without the cluster.
package session

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/shirzady1934/kubectl-deadlines/internal/identity"
	"github.com/shirzady1934/kubectl-deadlines/internal/wire"
)

// Version is the session file format version.
const Version = 1

// Meta describes a session.
type Meta struct {
	Version    int                      `json:"version"`
	ID         string                   `json:"id"`
	Context    string                   `json:"context,omitempty"`
	Start      time.Time                `json:"start"`
	CountStart time.Time                `json:"count_start"`
	End        time.Time                `json:"end"`
	Observed   map[string]bool          `json:"observed"` // pod UIDs in scope
	Skews      map[string]time.Duration `json:"skews,omitempty"`
	Nodes      map[string]string        `json:"nodes"`           // node → status ("ok", "late", the reason it is uncovered)
	Ports      []uint16                 `json:"ports,omitempty"` // --port`
	Notes      []string                 `json:"notes,omitempty"`
}

type record struct {
	Meta     *Meta              `json:"meta,omitempty"`
	Line     *wire.Line         `json:"line,omitempty"`
	Timeline *identity.Timeline `json:"timeline,omitempty"`
}

// Writer appends records to a gzip NDJSON file as they arrive, so a crash
// keeps what was received.
type Writer struct {
	f  *os.File
	gz *gzip.Writer
	bw *bufio.Writer
	en *json.Encoder
}

// Create opens a new session file (mode 0600: it holds traffic metadata).
func Create(path string) (*Writer, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	gz := gzip.NewWriter(f)
	bw := bufio.NewWriter(gz)
	return &Writer{f: f, gz: gz, bw: bw, en: json.NewEncoder(bw)}, nil
}

// Line appends a probe line.
func (w *Writer) Line(l *wire.Line) error { return w.en.Encode(record{Line: l}) }

// Flush makes what was written so far readable.
func (w *Writer) Flush() error {
	if err := w.bw.Flush(); err != nil {
		return err
	}
	return w.gz.Flush()
}

// Close writes the meta and timeline records and closes the file.
func (w *Writer) Close(m *Meta, tl *identity.Timeline) error {
	m.Version = Version
	if err := w.en.Encode(record{Timeline: tl}); err != nil {
		return err
	}
	if err := w.en.Encode(record{Meta: m}); err != nil {
		return err
	}
	if err := w.bw.Flush(); err != nil {
		return err
	}
	if err := w.gz.Close(); err != nil {
		return err
	}
	return w.f.Close()
}

// Session is a session file's content.
type Session struct {
	Meta     *Meta
	Lines    []wire.Line
	Timeline *identity.Timeline
}

// Read loads a session file. A file cut short (a crash) loads up to the cut,
// without meta or timeline, and is reported as an error.
func Read(r io.Reader) (*Session, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(gz)
	s := &Session{}
	for {
		var rec record
		if err := dec.Decode(&rec); err != nil {
			if err == io.EOF {
				break
			}
			return s, fmt.Errorf("session file cut short after %d lines: %w", len(s.Lines), err)
		}
		switch {
		case rec.Line != nil:
			s.Lines = append(s.Lines, *rec.Line)
		case rec.Timeline != nil:
			s.Timeline = rec.Timeline
		case rec.Meta != nil:
			s.Meta = rec.Meta
		}
	}
	if s.Meta == nil || s.Timeline == nil {
		return s, fmt.Errorf("session file has no summary (the session did not finish)")
	}
	if s.Meta.Version != Version {
		return s, fmt.Errorf("session file version %d, this build reads %d", s.Meta.Version, Version)
	}
	return s, nil
}
