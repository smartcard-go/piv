package main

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

// How piv writes what it reports, for people: aligned columns of plain
// words, grouped under a title where there is more than one group, and
// nothing a script would want to parse; --json is for scripts.

// sheet writes rows of cells in aligned columns, grouped in sections: a
// title, its rows indented below it, a blank line before the next. A
// header names a table's columns, and a rule of dashes as wide as each
// column divides it from the rows. Nothing is written before flush, which
// knows the columns' widths.
type sheet struct {
	w      io.Writer
	lines  []sheetLine
	indent string // the rows', within a section
}

// sheetLine is a row of cells, a header's rule, or else a title, or a blank
// line where text is empty.
type sheetLine struct {
	indent string
	cells  []string
	rule   bool
	text   string
}

func (l sheetLine) tabular() bool { return l.cells != nil || l.rule }

func newSheet(w io.Writer) *sheet { return &sheet{w: w} }

// section starts a section titled title. The rows before the first section
// have none, and are not indented.
func (s *sheet) section(title string) {
	if len(s.lines) > 0 {
		s.lines = append(s.lines, sheetLine{})
	}
	s.indent = "  "
	s.lines = append(s.lines, sheetLine{text: title})
}

// header names the columns of the rows below it, in capitals, and rules
// them off.
func (s *sheet) header(names ...string) {
	for i, n := range names {
		names[i] = strings.ToUpper(n)
	}
	s.row(names...)
	s.lines = append(s.lines, sheetLine{indent: s.indent, rule: true})
}

// row writes cells, empty ones left out at the end, in aligned columns.
func (s *sheet) row(cells ...string) {
	for len(cells) > 0 && cells[len(cells)-1] == "" {
		cells = cells[:len(cells)-1]
	}
	s.lines = append(s.lines, sheetLine{indent: s.indent, cells: append([]string{}, cells...)})
}

// flush writes the lines, each run of rows a table whose columns are
// aligned.
func (s *sheet) flush() error {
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

// writeTable writes rows in columns two spaces apart. As text/tabwriter
// has it, a row's last cell does not widen its column, so that a long one,
// such as a subject, pushes no other row's cells aside; a rule's dashes are
// as wide as the widest cell of their column, its last included.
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
		var columns int // the header's, above the rule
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

// writeConformance writes what err, a [piv.NonconformantError], says an
// object lacks of SP 800-73-5 part 1, a line each, below a title; nothing
// where err is nil.
func writeConformance(w io.Writer, err error) error {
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

// capitalized is s with its first letter a capital.
func capitalized(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	return string(unicode.ToUpper(r)) + s[n:]
}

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
	switch soon := expiresSoon(t, now); {
	case soon == "expired":
		return "expired " + date
	case soon != "":
		return "expires " + date + ", " + strings.TrimPrefix(soon, "expires ")
	}
	return "expires " + date
}

// expiresCell is when something expires, as a column named for it has it: the
// date, and how soon where that is within a month, or that it has.
func expiresCell(t, now time.Time) string {
	date := t.UTC().Format(time.DateOnly)
	if soon := expiresSoon(t, now); soon != "" {
		return date + " (" + strings.TrimPrefix(soon, "expires ") + ")"
	}
	return date
}

// expiresSoon says how soon t is, where it is within a month or past: "expired",
// "expires today", "expires in 3 days"; and nothing otherwise.
func expiresSoon(t, now time.Time) string {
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
