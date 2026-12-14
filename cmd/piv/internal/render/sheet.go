// Package render formats PIV card objects, certificates, biometrics, and tables.
package render

import (
	"errors"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/smartcard-go/clikit/sheet"

	"github.com/smartcard-go/piv"
)

// Type aliases and functions delegated to smartcard-go/clikit/sheet.
type (
	Sheet = sheet.Sheet
	Node  = sheet.Node
)

var (
	NewSheet      = sheet.New
	Leaf          = sheet.Leaf
	Detailed      = sheet.Detailed
	Details       = sheet.Details
	WriteTree     = sheet.WriteTree
	HexOf         = sheet.HexOf
	IsZero        = sheet.IsZero
	DateOf        = sheet.DateOf
	Tries         = sheet.Tries
	Expiry        = sheet.Expiry
	ExpiresCell   = sheet.ExpiresCell
	ExpiresSoon   = sheet.ExpiresSoon
	ShortOIDName  = sheet.ShortOIDName
	OIDName       = sheet.OIDName
	PublicKeyName = sheet.PublicKeyName
)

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
