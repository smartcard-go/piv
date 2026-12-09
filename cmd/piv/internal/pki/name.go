// Package pki holds the CLI's X.509 certificate, public key, distinguished
// name, and CRL revocation helpers. It has no PC/SC or CLI framework
// dependencies.
package pki

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"slices"
	"strings"

	"github.com/smartcard-go/piv/cmd/piv/internal/clierr"
)

// The attribute types a subject may name, RFC 4514 §3 and RFC 4519.
var nameAttributes = map[string]asn1.ObjectIdentifier{
	"CN":           {2, 5, 4, 3},
	"SERIALNUMBER": {2, 5, 4, 5},
	"C":            {2, 5, 4, 6},
	"L":            {2, 5, 4, 7},
	"ST":           {2, 5, 4, 8},
	"STREET":       {2, 5, 4, 9},
	"O":            {2, 5, 4, 10},
	"OU":           {2, 5, 4, 11},
	"DC":           {0, 9, 2342, 19200300, 100, 1, 25},
	"UID":          {0, 9, 2342, 19200300, 100, 1, 1},
}

// ParseName parses a distinguished name in RFC 4514 notation (attributes most
// specific first, comma-separated, with backslash escapes).
func ParseName(s string) (pkix.Name, error) {
	if strings.HasPrefix(s, "-") {
		return pkix.Name{}, clierr.Usage("--subject needs a NAME, such as \"CN=A. Person\", not %q", s)
	}
	var parts []string
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			i++
			b.WriteByte(s[i])
		case s[i] == ',':
			parts = append(parts, b.String())
			b.Reset()
		default:
			b.WriteByte(s[i])
		}
	}
	parts = append(parts, b.String())
	var name pkix.Name
	for _, part := range slices.Backward(parts) {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		oid, known := nameAttributes[strings.ToUpper(strings.TrimSpace(k))]
		switch {
		case !ok || strings.TrimSpace(v) == "":
			return pkix.Name{}, clierr.Usage("--subject %q: %q is not TYPE=VALUE", s, part)
		case !known:
			return pkix.Name{}, clierr.Usage("--subject %q: an attribute type %q, not one of CN, O, OU, C, L, ST, STREET, SERIALNUMBER, DC, UID", s, k)
		}
		name.ExtraNames = append(name.ExtraNames, pkix.AttributeTypeAndValue{Type: oid, Value: strings.TrimSpace(v)})
	}
	return name, nil
}
