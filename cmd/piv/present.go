package main

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"
)

// How piv writes what it reports, for people: aligned columns of plain
// words, grouped under a title where there is more than one group, and
// nothing a script would want to parse; --json is for scripts.

// sheet writes rows of cells in aligned columns, grouped in sections: a
// title, its rows indented below it, a blank line before the next.
type sheet struct {
	tw     *tabwriter.Writer
	indent string // the rows', within a section
	wrote  bool
}

func newSheet(w io.Writer) *sheet {
	return &sheet{tw: tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)}
}

// section starts a section titled title. The rows before the first section
// have none, and are not indented.
func (s *sheet) section(title string) {
	if s.wrote {
		_, _ = fmt.Fprintln(s.tw)
	}
	s.indent, s.wrote = "  ", true
	_, _ = fmt.Fprintln(s.tw, title)
}

// row writes cells, empty ones left out at the end, in aligned columns.
func (s *sheet) row(cells ...string) {
	for len(cells) > 0 && cells[len(cells)-1] == "" {
		cells = cells[:len(cells)-1]
	}
	s.wrote = true
	_, _ = fmt.Fprintln(s.tw, s.indent+strings.Join(cells, "\t"))
}

func (s *sheet) flush() error { return s.tw.Flush() }

// tries says where a PIN or finger stands: verified, blocked, or the tries
// left.
func tries(verified, blocked bool, retries *int) string {
	switch {
	case verified:
		return "verified"
	case blocked:
		return "blocked"
	case retries == nil:
		return ""
	case *retries == 1:
		return "1 try left"
	}
	return fmt.Sprintf("%d tries left", *retries)
}

// soon is how near an expiry is worth a warning.
const soon = 30 * 24 * time.Hour

// expiry says when something expires, and how soon where that is within a
// month, or that it has.
func expiry(t, now time.Time) string {
	date := t.UTC().Format(time.DateOnly)
	left := t.Sub(now)
	switch {
	case left < 0:
		return "expired " + date
	case left < 24*time.Hour:
		return "expires " + date + ", today"
	case left < soon:
		days := int(left.Hours()/24 + 0.5)
		if days == 1 {
			return "expires " + date + ", in 1 day"
		}
		return fmt.Sprintf("expires %s, in %d days", date, days)
	}
	return "expires " + date
}
