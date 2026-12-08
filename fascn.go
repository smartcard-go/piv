package piv

import (
	"errors"
	"fmt"
	"strings"
)

// FASCN is a Federal Agency Smart Credential Number, as TIG SCEPACS lays it
// out and SP 800-73-5 part 1 §3.1.2 has the CHUID hold it: fields of decimal
// digits. Its Agency Code, System Code and Credential Number together, the
// FASC-N Identifier, name the card; the other fields may be all zeros.
type FASCN struct {
	AgencyCode       string // 4 digits: the agency, SP 800-87
	SystemCode       string // 4 digits: the agency's system
	CredentialNumber string // 6 digits: the credential, within the system
	CredentialSeries string // 1 digit (CS): which series of credentials
	CredentialIssue  string // 1 digit (ICI): which issue of this credential
	PersonIdentifier string // 10 digits (PI)
	OrgCategory      string // 1 digit (OC): see OrganizationalCategory
	OrgIdentifier    string // 4 digits (OI)
	Association      string // 1 digit (POA): see PersonAssociation
}

// The 5-bit characters of a FASC-N, TIG SCEPACS §6: each a 4-bit binary-coded
// decimal, least significant bit first, and a bit of odd parity.
const (
	fascnLength         = 25
	fascnCharacters     = 40     // 200 bits, 5 each
	fascnStartSentinel  = 0b1011 // SS
	fascnFieldSeparator = 0b1101 // FS
	fascnEndSentinel    = 0b1111 // ES
)

// fascnLayout is the FASC-N's characters: a field's digits, or a separator.
var fascnLayout = []struct {
	field  func(*FASCN) *string
	digits int
	sep    byte // where field is nil
}{
	{sep: fascnStartSentinel},
	{field: func(f *FASCN) *string { return &f.AgencyCode }, digits: 4},
	{sep: fascnFieldSeparator},
	{field: func(f *FASCN) *string { return &f.SystemCode }, digits: 4},
	{sep: fascnFieldSeparator},
	{field: func(f *FASCN) *string { return &f.CredentialNumber }, digits: 6},
	{sep: fascnFieldSeparator},
	{field: func(f *FASCN) *string { return &f.CredentialSeries }, digits: 1},
	{sep: fascnFieldSeparator},
	{field: func(f *FASCN) *string { return &f.CredentialIssue }, digits: 1},
	{sep: fascnFieldSeparator},
	{field: func(f *FASCN) *string { return &f.PersonIdentifier }, digits: 10},
	{field: func(f *FASCN) *string { return &f.OrgCategory }, digits: 1},
	{field: func(f *FASCN) *string { return &f.OrgIdentifier }, digits: 4},
	{field: func(f *FASCN) *string { return &f.Association }, digits: 1},
	{sep: fascnEndSentinel},
}

// ErrFASCN is 25 bytes that are not a FASC-N: a character of even parity, a
// sentinel or separator out of place, a digit that is not one, or a
// longitudinal redundancy character that does not match.
var ErrFASCN = errors.New("piv: not a FASC-N")

// ParseFASCN reads a FASC-N, as the CHUID's 30 or a pivFASC-N holds it.
func ParseFASCN(b []byte) (FASCN, error) {
	if len(b) != fascnLength {
		return FASCN{}, fmt.Errorf("%w: %d bytes, not %d", ErrFASCN, len(b), fascnLength)
	}
	chars := make([]byte, fascnCharacters)
	var lrc byte
	for i := range chars {
		c := fascnCharacter(b, i)
		if bitsSet(c)%2 != 1 {
			return FASCN{}, fmt.Errorf("%w: character %d has even parity", ErrFASCN, i+1)
		}
		chars[i] = c & 0x0F
		if i < fascnCharacters-1 {
			lrc ^= chars[i]
		}
	}
	if chars[fascnCharacters-1] != lrc {
		return FASCN{}, fmt.Errorf("%w: its longitudinal redundancy character is %X, not %X", ErrFASCN, chars[fascnCharacters-1], lrc)
	}
	var f FASCN
	i := 0
	for _, l := range fascnLayout {
		if l.field == nil {
			if chars[i] != l.sep {
				return FASCN{}, fmt.Errorf("%w: character %d is %X, not a %s", ErrFASCN, i+1, chars[i], separatorName(l.sep))
			}
			i++
			continue
		}
		var digits strings.Builder
		for range l.digits {
			if chars[i] > 9 {
				return FASCN{}, fmt.Errorf("%w: character %d is %X, not a digit", ErrFASCN, i+1, chars[i])
			}
			digits.WriteByte('0' + chars[i])
			i++
		}
		*l.field(&f) = digits.String()
	}
	return f, nil
}

func separatorName(sep byte) string {
	return map[byte]string{fascnStartSentinel: "start sentinel", fascnFieldSeparator: "field separator", fascnEndSentinel: "end sentinel"}[sep]
}

// fascnCharacter is the i-th 5-bit character of b, its bits in the order
// TIG SCEPACS writes them, b1 first, as a value: b1 + 2·b2 + 4·b4 + 8·b8, and
// the parity bit as 16.
func fascnCharacter(b []byte, i int) byte {
	var c byte
	for k := range 5 {
		bit := i*5 + k
		if b[bit/8]&(0x80>>(bit%8)) != 0 {
			c |= 1 << k
		}
	}
	return c
}

func bitsSet(c byte) int {
	n := 0
	for ; c != 0; c &= c - 1 {
		n++
	}
	return n
}

// MarshalBinary writes the FASC-N's 25 bytes, its fields' digits framed by
// the sentinels and separators, each character with its parity, and the
// longitudinal redundancy character.
func (f FASCN) MarshalBinary() ([]byte, error) { //nolint:gocritic // a value, as a FASC-N is: it prints as one
	chars := make([]byte, 0, fascnCharacters)
	for _, l := range fascnLayout {
		if l.field == nil {
			chars = append(chars, l.sep)
			continue
		}
		v := *l.field(&f)
		if len(v) != l.digits || strings.Trim(v, "0123456789") != "" {
			return nil, fmt.Errorf("%w: a field of %q, not %d digits", ErrFASCN, v, l.digits)
		}
		for _, d := range []byte(v) {
			chars = append(chars, d-'0')
		}
	}
	var lrc byte
	for _, c := range chars {
		lrc ^= c
	}
	chars = append(chars, lrc)
	b := make([]byte, fascnLength)
	for i, c := range chars {
		if bitsSet(c)%2 == 0 {
			c |= 0x10 // odd parity
		}
		for k := range 5 {
			if c&(1<<k) != 0 {
				bit := i*5 + k
				b[bit/8] |= 0x80 >> (bit % 8)
			}
		}
	}
	return b, nil
}

// Identifier is the FASC-N Identifier: the Agency Code, System Code and
// Credential Number, which together name the card, SP 800-73-5 part 1
// §3.1.2.
func (f FASCN) Identifier() string { //nolint:gocritic // a value, as a FASC-N is: it prints as one
	return f.AgencyCode + f.SystemCode + f.CredentialNumber
}

// String writes the fields in order, separated by dashes.
func (f FASCN) String() string {
	return strings.Join([]string{
		f.AgencyCode, f.SystemCode, f.CredentialNumber, f.CredentialSeries, f.CredentialIssue,
		f.PersonIdentifier, f.OrgCategory, f.OrgIdentifier, f.Association,
	}, "-")
}

// OrganizationalCategory is the OC field in words, TIG SCEPACS §6.
func (f FASCN) OrganizationalCategory() string { //nolint:gocritic // a value, as a FASC-N is: it prints as one
	return map[string]string{
		"1": "federal government agency", "2": "state government agency",
		"3": "commercial enterprise", "4": "foreign government",
	}[f.OrgCategory]
}

// PersonAssociation is the POA field in words, TIG SCEPACS §6.
func (f FASCN) PersonAssociation() string { //nolint:gocritic // a value, as a FASC-N is: it prints as one
	return map[string]string{
		"1": "employee", "2": "civil", "3": "executive staff", "4": "uniformed service",
		"5": "contractor", "6": "organizational affiliate", "7": "organizational beneficiary",
	}[f.Association]
}

// The FASC-N Identifier of a card that a federal agency did not issue: a
// PIV-I card, whose FASC-N, as FICAM's PIV Interoperability for Non-Federal
// Issuers has it, carries agency code 9999, system code 9999 and credential
// number 999999. It names no card: the CHUID's Card UUID does.
const nonFederalIdentifier = "99999999999999"

// NonFederal reports whether the FASC-N is a non-federal issuer's, a PIV-I
// card's: agency code 9999, system code 9999 and credential number 999999.
// Its FASC-N Identifier then names no card, and the Card UUID does.
func (f FASCN) NonFederal() bool { return f.Identifier() == nonFederalIdentifier } //nolint:gocritic // a value, as a FASC-N is

// Characters are the FASC-N's 40 characters, as TIG SCEPACS §6 lays them out,
// each its 4-bit value without its parity bit: the start sentinel (B), the
// fields' digits and the separators (D) between them, the end sentinel (F),
// and the longitudinal redundancy character, the exclusive or of the 39
// before it.
func (f FASCN) Characters() ([]byte, error) { //nolint:gocritic // a value, as a FASC-N is
	b, err := f.MarshalBinary()
	if err != nil {
		return nil, err
	}
	chars := make([]byte, fascnCharacters)
	for i := range chars {
		chars[i] = fascnCharacter(b, i) & 0x0F
	}
	return chars, nil
}
