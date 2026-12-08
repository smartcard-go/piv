package main

import (
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"reflect"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/smartcard-go/piv/biometric"
)

// writeFields writes v, a struct of package piv's, as a table of its fields:
// a name, in words, and the value, as people read it.
func writeFields(w io.Writer, v any) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	rv := reflect.Indirect(reflect.ValueOf(v))
	rt := rv.Type()
	for i := range rt.NumField() {
		f := rt.Field(i)
		if !f.IsExported() {
			continue
		}
		for _, line := range fieldLines(rv.Field(i)) {
			_, _ = fmt.Fprintf(tw, "%s\t%s\n", words(f.Name), line)
		}
	}
	return tw.Flush()
}

// fieldLines is a field's value, as one line or, for a list, one a value.
func fieldLines(v reflect.Value) []string {
	switch x := v.Interface().(type) {
	case time.Time:
		if x.IsZero() {
			return []string{"-"}
		}
		return []string{x.Format(time.DateOnly)}
	case *x509.Certificate:
		if x == nil {
			return []string{"-"}
		}
		return []string{fmt.Sprintf("%s, issued by %s, until %s", x.Subject, x.Issuer, x.NotAfter.Format(time.DateOnly))}
	case fmt.Stringer:
		return []string{x.String()} // a UUID
	case []byte:
		if len(x) == 0 {
			return []string{"-"}
		}
		return []string{strings.ToUpper(hex.EncodeToString(x))}
	case [][]byte: // the BITs of the BIT Group Template
		lines := make([]string, 0, len(x))
		for _, b := range x {
			lines = append(lines, bitLine(b))
		}
		return lines
	case string:
		if x == "" {
			return []string{"-"}
		}
		return []string{x}
	}
	if v.Kind() == reflect.Slice {
		lines := make([]string, 0, v.Len())
		for i := range v.Len() {
			lines = append(lines, fmt.Sprintf("%+v", v.Index(i).Interface()))
		}
		if len(lines) == 0 {
			return []string{"-"}
		}
		return lines
	}
	return []string{fmt.Sprint(v.Interface())}
}

// bitLine is a BIT of on-card comparison, as SP 800-76-2 table 7 has it.
func bitLine(b []byte) string {
	bit, err := biometric.ParseBIT(b)
	if err != nil {
		return strings.ToUpper(hex.EncodeToString(b))
	}
	s := fmt.Sprintf("reference %02X, finger %d, format %04X:%04X", bit.Reference, bit.Header.Subtype, bit.Header.FormatOwner, bit.Header.FormatType)
	if p := bit.Header.Parameters; p != nil {
		s += fmt.Sprintf(", %d to %d minutiae", p.Minutiae[0], p.Minutiae[1])
	}
	return s
}

// words is a Go name in words: CardUUID is "card UUID", OnCardCerts "on card
// certs".
func words(name string) string {
	var out []string
	rs := []rune(name)
	cur := make([]rune, 0, len(rs))
	for i, r := range rs {
		boundary := i > 0 && ((unicode.IsUpper(r) &&
			(unicode.IsLower(rs[i-1]) || (i+1 < len(rs) && unicode.IsLower(rs[i+1])))) ||
			(unicode.IsDigit(r) && !unicode.IsDigit(rs[i-1])))
		if boundary {
			out = append(out, string(cur))
			cur = nil
		}
		cur = append(cur, r)
	}
	out = append(out, string(cur))
	for i, w := range out {
		if len([]rune(w)) > 1 && strings.ToUpper(w) == w {
			continue // an acronym: UUID, FASCN
		}
		if i == 0 {
			out[i] = strings.ToUpper(w[:1]) + strings.ToLower(w[1:])
		} else {
			out[i] = strings.ToLower(w)
		}
	}
	return strings.Join(out, " ")
}
