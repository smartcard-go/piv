package render

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/smartcard-go/piv"
)

// The JSON DTOs written with --json. Their fields are the command's stable
// script interface.

// ReaderJSON describes a PC/SC reader and whether it holds a PIV card.
type ReaderJSON struct {
	Index  int    `json:"index"`
	Reader string `json:"reader"`
	PIV    string `json:"piv,omitempty"`
	Status string `json:"status,omitempty"`
}

// PINJSON describes the status of one PIN reference on a card.
type PINJSON struct {
	Reference string `json:"reference"`
	Name      string `json:"name"`
	Primary   bool   `json:"primary"`
	Verified  bool   `json:"verified"`
	Blocked   bool   `json:"blocked"`
	Retries   *int   `json:"retries,omitempty"`
}

// OCCJSON describes the status of an on-card comparison finger reference.
type OCCJSON struct {
	Reference string `json:"reference"`
	Name      string `json:"name"`
	Finger    byte   `json:"finger"`
	Least     int    `json:"least_minutiae,omitempty"`
	Most      int    `json:"most_minutiae,omitempty"`
	Verified  bool   `json:"verified"`
	Blocked   bool   `json:"blocked"`
	Retries   *int   `json:"retries,omitempty"`
}

// AccessJSON summarizes the PINs and OCC fingers guarding a card.
type AccessJSON struct {
	PINs    []PINJSON `json:"pins"`
	Fingers []OCCJSON `json:"fingers"`
}

// CertificateJSON summarizes a slot's certificate.
type CertificateJSON struct {
	Slot      string    `json:"slot"`
	Name      string    `json:"name"`
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	Serial    string    `json:"serial"`
	Algorithm string    `json:"algorithm"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	Expired   bool      `json:"expired"`
	PEM       string    `json:"pem,omitempty"`
}

// SignatureJSON records the result of verifying an issuer signature.
type SignatureJSON struct {
	Valid  bool   `json:"valid"`
	Signer string `json:"signer,omitempty"`
	Error  string `json:"error,omitempty"`
}

func (s *SignatureJSON) String() string {
	if s.Valid {
		return "signed by " + s.Signer
	}
	return "does not hold: " + strings.TrimPrefix(s.Error, "piv: ")
}

// CheckedJSON records one object checked by `piv check signatures`.
type CheckedJSON struct {
	SignatureJSON

	Object  string   `json:"object"`
	Present bool     `json:"present"`
	Hashes  []string `json:"hashes,omitempty"`
}

func (c *CheckedJSON) String() string {
	switch {
	case !c.Present:
		return "none"
	case c.Valid && len(c.Hashes) > 0:
		return c.SignatureJSON.String() + "; hashes match " + strings.Join(c.Hashes, ", ")
	}
	return c.SignatureJSON.String()
}

// FASCNJSON wraps piv.FASCN to preserve its stable --json field names.
type FASCNJSON struct {
	piv.FASCN `json:"-"`
}

func (f *FASCNJSON) String() string { return f.FASCN.String() }

// MarshalJSON encodes the decoded FASC-N fields.
func (f *FASCNJSON) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		AgencyCode       string `json:"AgencyCode"`
		SystemCode       string `json:"SystemCode"`
		CredentialNumber string `json:"CredentialNumber"`
		CredentialSeries string `json:"CredentialSeries"`
		CredentialIssue  string `json:"CredentialIssue"`
		PersonIdentifier string `json:"PersonIdentifier"`
		OrgCategory      string `json:"OrgCategory"`
		OrgIdentifier    string `json:"OrgIdentifier"`
		Association      string `json:"Association"`
	}(f.FASCN))
}

// CHUIDJSON summarizes the Card Holder Unique Identifier for `piv info`.
type CHUIDJSON struct {
	CardUUID       string         `json:"card_uuid"`
	CardholderUUID string         `json:"cardholder_uuid,omitempty"`
	FASCN          string         `json:"fascn,omitempty"`
	FASCNFields    *FASCNJSON     `json:"fascn_fields,omitempty"`
	Expiry         string         `json:"expiry"`
	Signed         bool           `json:"signed"`
	Signature      *SignatureJSON `json:"signature,omitempty"`
}

// InfoJSON summarizes what a card holds without requiring a PIN.
type InfoJSON struct {
	Reader         string            `json:"reader"`
	Version        string            `json:"version"`
	AID            string            `json:"aid"`
	Algorithms     []string          `json:"algorithms,omitempty"`
	PINs           []PINJSON         `json:"pins"`
	Fingers        []OCCJSON         `json:"fingers,omitempty"`
	CHUID          *CHUIDJSON        `json:"chuid,omitempty"`
	SecurityObject *SignatureJSON    `json:"security_object,omitempty"`
	Certificates   []CertificateJSON `json:"certificates"`
}

// ObjectJSON summarizes a data object's presence and size on the card.
type ObjectJSON struct {
	Tag    string `json:"tag"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Size   int    `json:"size,omitempty"`
}

// CertificateOf builds a CertificateJSON for cert in slot s.
func CertificateOf(c *piv.Card, s piv.Slot, cert *x509.Certificate, withPEM bool) CertificateJSON {
	alg := cert.PublicKeyAlgorithm.String()
	if c != nil {
		if k, err := c.KeyFor(s, cert.PublicKey); err == nil {
			alg = k.Algorithm().String()
		}
	}
	j := CertificateJSON{
		Slot:      fmt.Sprintf("%02X", byte(s)),
		Name:      s.Name(),
		Subject:   cert.Subject.String(),
		Issuer:    cert.Issuer.String(),
		Serial:    cert.SerialNumber.Text(16),
		Algorithm: alg,
		NotBefore: cert.NotBefore.UTC(),
		NotAfter:  cert.NotAfter.UTC(),
		Expired:   time.Now().After(cert.NotAfter),
	}
	if withPEM {
		j.PEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	}
	return j
}

// WriteReaders writes the table printed by `piv readers`.
func WriteReaders(w io.Writer, rows []ReaderJSON) error {
	s := NewSheet(w)
	s.Header("#", "reader", "card")
	for _, r := range rows {
		what := "PIV card"
		if r.PIV == "" {
			what = r.Status
		}
		s.Row(strconv.Itoa(r.Index), r.Reader, what)
	}
	return s.Flush()
}

// WriteAccessRows appends the PIN and OCC status rows to s.
func WriteAccessRows(s *Sheet, a *AccessJSON) {
	rows := make([][3]string, 0, len(a.PINs)+len(a.Fingers))
	details := false
	for _, p := range a.PINs {
		note := ""
		if p.Primary && len(a.PINs) > 1 {
			note = "asked for first"
		}
		rows = append(rows, [3]string{p.Name, Tries(p.Verified, p.Blocked, p.Retries), note})
	}
	for _, f := range a.Fingers {
		var note []string
		if f.Finger != 0 {
			note = append(note, FingerName(f.Finger))
		}
		if f.Most > 0 {
			note = append(note, fmt.Sprintf("%d to %d minutiae", f.Least, f.Most))
		}
		rows = append(rows, [3]string{f.Name, Tries(f.Verified, f.Blocked, f.Retries), strings.Join(note, ", ")})
	}
	for _, r := range rows {
		details = details || r[2] != ""
	}
	if details {
		s.Header("name", "status", "details")
	} else {
		s.Header("name", "status")
	}
	for _, r := range rows {
		s.Row(r[:]...)
	}
}

// WriteAccess writes the table printed by `piv access status`.
func WriteAccess(w io.Writer, a *AccessJSON) error {
	s := NewSheet(w)
	WriteAccessRows(s, a)
	return s.Flush()
}

// WriteObjects writes the table printed by `piv objects list`.
func WriteObjects(w io.Writer, out []ObjectJSON) error {
	s := NewSheet(w)
	s.Header("tag", "object", "contents")
	for _, o := range out {
		var what string
		switch o.Status {
		case "guarded":
			what = "PIN protected"
		case "empty":
			what = "empty"
		case "present":
			what = fmt.Sprintf("%d bytes", o.Size)
		}
		s.Row(o.Tag, o.Name, what)
	}
	return s.Flush()
}

// WriteChecked writes the table printed by `piv check signatures`.
func WriteChecked(w io.Writer, results []*CheckedJSON) error {
	s := NewSheet(w)
	s.Header("object", "signature")
	for _, r := range results {
		s.Row(r.Object, r.String())
	}
	return s.Flush()
}

var mainSlots = []piv.Slot{
	piv.SlotAuthentication,
	piv.SlotSignature,
	piv.SlotKeyManagement,
	piv.SlotCardAuthentication,
}

// WriteInfo writes the human-readable card summary for `piv info`.
func WriteInfo(w io.Writer, in *InfoJSON, verbose bool) error {
	now := time.Now()
	s := NewSheet(w)
	s.Row("Reader", in.Reader)
	if verbose {
		s.Row("PIV AID", strings.ToUpper(in.AID)+" (application version "+in.Version+")")
		if len(in.Algorithms) > 0 {
			s.Row("Algorithms listed", strings.Join(in.Algorithms, ", "))
		}
	}
	if ch := in.CHUID; ch == nil {
		s.Row("CHUID", "none")
	} else {
		s.Row("Card UUID", ch.CardUUID)
		if ch.CardholderUUID != "" {
			s.Row("Cardholder UUID", ch.CardholderUUID)
		}
		if ch.FASCNFields != nil {
			s.Row("FASC-N", ch.FASCNFields.String())
		}
		about := []string{"not signed"}
		switch {
		case ch.Signature != nil:
			about[0] = ch.Signature.String()
		case ch.Signed:
			about[0] = "signed"
		}
		if t, err := time.Parse(time.DateOnly, ch.Expiry); err == nil {
			about = append([]string{Expiry(t, now)}, about...)
		}
		s.Row("CHUID", strings.Join(about, "; "))
	}
	if in.SecurityObject != nil {
		s.Row("Security Object", in.SecurityObject.String())
	}

	s.Section("Access")
	WriteAccessRows(s, &AccessJSON{PINs: in.PINs, Fingers: in.Fingers})

	s.Section("Slots")
	s.Header("slot", "purpose", "key", "expires", "subject")
	certs := make(map[string]*CertificateJSON, len(in.Certificates))
	for i := range in.Certificates {
		certs[in.Certificates[i].Slot] = &in.Certificates[i]
	}
	for sl := range piv.Slots() {
		ref := fmt.Sprintf("%02X", byte(sl))
		c, ok := certs[ref]
		switch {
		case ok:
			s.Row(ref, c.Name, c.Algorithm, ExpiresCell(c.NotAfter, now), c.Subject)
		case slices.Contains(mainSlots, sl):
			s.Row(ref, sl.Name(), "-", "-", "no certificate")
		}
	}
	return s.Flush()
}

// FingerName returns a finger position in words, SP 800-76-2 table 8 column B.
func FingerName(subtype byte) string {
	var side string
	switch subtype & 0x03 {
	case 0x01:
		side = "right"
	case 0x02:
		side = "left"
	}
	var finger string
	switch subtype & 0x1C {
	case 0x04:
		finger = "thumb"
	case 0x08:
		finger = "index finger"
	case 0x0C:
		finger = "middle finger"
	case 0x10:
		finger = "ring finger"
	case 0x14:
		finger = "little finger"
	}
	if side == "" || finger == "" {
		return fmt.Sprintf("finger %02X", subtype)
	}
	return side + " " + finger
}
