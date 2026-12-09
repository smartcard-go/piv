// Package render formats PIV card state, data objects, certificates, and
// biometric records for people (aligned tables and trees) and for scripts
// (JSON DTOs). It has no PC/SC or CLI framework dependencies.
package render

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/smartcard-go/piv"
)

// Sheet writes rows of cells in aligned columns, grouped into optional
// sections. Nothing is written until Flush, which computes column widths.
type Sheet struct {
	w      io.Writer
	lines  []sheetLine
	indent string
}

type sheetLine struct {
	indent string
	cells  []string
	rule   bool
	text   string
}

func (l sheetLine) tabular() bool { return l.cells != nil || l.rule }

// NewSheet returns a Sheet writing to w.
func NewSheet(w io.Writer) *Sheet { return &Sheet{w: w} }

// Section starts a titled section whose rows are indented two spaces.
func (s *Sheet) Section(title string) {
	if len(s.lines) > 0 {
		s.lines = append(s.lines, sheetLine{})
	}
	s.indent = "  "
	s.lines = append(s.lines, sheetLine{text: title})
}

// Header writes uppercased column names followed by a dashed rule.
func (s *Sheet) Header(names ...string) {
	upper := make([]string, len(names))
	for i, n := range names {
		upper[i] = strings.ToUpper(n)
	}
	s.Row(upper...)
	s.lines = append(s.lines, sheetLine{indent: s.indent, rule: true})
}

// Row appends a row of cells, trimming trailing empty cells.
func (s *Sheet) Row(cells ...string) {
	for len(cells) > 0 && cells[len(cells)-1] == "" {
		cells = cells[:len(cells)-1]
	}
	s.lines = append(s.lines, sheetLine{indent: s.indent, cells: append([]string{}, cells...)})
}

// Flush aligns each contiguous run of rows and writes the output to the sheet's writer.
func (s *Sheet) Flush() error {
	var b strings.Builder
	for i := 0; i < len(s.lines); {
		if !s.lines[i].tabular() {
			b.WriteString(s.lines[i].text + "\n")
			i++
			continue
		}
		j := i
		for j < len(s.lines) && s.lines[j].tabular() {
			j++
		}
		writeTable(&b, s.lines[i:j])
		i = j
	}
	s.lines = nil
	_, err := io.WriteString(s.w, b.String())
	return err
}

func writeTable(b *strings.Builder, lines []sheetLine) {
	var width, widest []int
	grow := func(ws *[]int, k, n int) {
		for len(*ws) <= k {
			*ws = append(*ws, 0)
		}
		(*ws)[k] = max((*ws)[k], n)
	}
	for _, l := range lines {
		for k, c := range l.cells {
			n := utf8.RuneCountInString(c)
			grow(&widest, k, n)
			if k < len(l.cells)-1 {
				grow(&width, k, n)
			}
		}
	}
	write := func(indent string, cells []string) {
		b.WriteString(indent)
		for k, c := range cells {
			b.WriteString(c)
			if k < len(cells)-1 {
				w := 0
				if k < len(width) {
					w = width[k]
				}
				b.WriteString(strings.Repeat(" ", w-utf8.RuneCountInString(c)+2))
			}
		}
		b.WriteString("\n")
	}
	for i, l := range lines {
		if !l.rule {
			write(l.indent, l.cells)
			continue
		}
		var columns int
		if i > 0 {
			columns = len(lines[i-1].cells)
		}
		dashes := make([]string, columns)
		for k := range dashes {
			dashes[k] = strings.Repeat("-", widest[k])
		}
		write(l.indent, dashes)
	}
}

// WriteConformance writes the SP 800-73-5 part 1 problems from a
// *piv.NonconformantError, or nothing if err is nil or another error.
func WriteConformance(w io.Writer, err error) error {
	nc, ok := errors.AsType[*piv.NonconformantError](err)
	if !ok {
		return nil
	}
	var b strings.Builder
	b.WriteString("\nConformance error, SP 800-73-5 part 1:\n")
	for _, p := range nc.Problems {
		b.WriteString("- " + capitalized(p) + "\n")
	}
	_, err = io.WriteString(w, b.String())
	return err
}

func capitalized(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	return string(unicode.ToUpper(r)) + s[n:]
}

// Tries formats a PIN or OCC verification status.
func Tries(verified, blocked bool, retries *int) string {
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

const soon = 30 * 24 * time.Hour

// Expiry formats a date with a warning when expired or within 30 days.
func Expiry(t, now time.Time) string {
	date := t.UTC().Format(time.DateOnly)
	switch s := ExpiresSoon(t, now); {
	case s == "expired":
		return "expired " + date
	case s != "":
		return "expires " + date + ", " + strings.TrimPrefix(s, "expires ")
	}
	return "expires " + date
}

// ExpiresCell formats an expiry column cell with parenthetical warning when near.
func ExpiresCell(t, now time.Time) string {
	date := t.UTC().Format(time.DateOnly)
	if s := ExpiresSoon(t, now); s != "" {
		return date + " (" + strings.TrimPrefix(s, "expires ") + ")"
	}
	return date
}

// ExpiresSoon describes an expired or near-expiring time, or returns "".
func ExpiresSoon(t, now time.Time) string {
	switch left := t.Sub(now); {
	case left < 0:
		return "expired"
	case left < 24*time.Hour:
		return "expires today"
	case left < soon:
		if days := int(left.Hours()/24 + 0.5); days != 1 {
			return fmt.Sprintf("expires in %d days", days)
		}
		return "expires in 1 day"
	}
	return ""
}
