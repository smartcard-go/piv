package render

import (
	"crypto/x509"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/smartcard-go/clikit/sheet"

	"github.com/smartcard-go/piv"
)

// ReaderStatus describes a PC/SC reader and whether it holds a PIV card.
type ReaderStatus struct {
	Index  int
	Reader string
	PIV    string
	Status string
}

// PINStatus describes the status of one PIN reference on a card.
type PINStatus struct {
	Name     string
	Primary  bool
	Verified bool
	Blocked  bool
	Retries  *int
}

// FingerStatus describes the status of an on-card comparison finger reference.
type FingerStatus struct {
	Name     string
	Finger   byte
	Least    int
	Most     int
	Verified bool
	Blocked  bool
	Retries  *int
}

// SlotSummary summarizes a slot's certificate for `piv info`.
type SlotSummary struct {
	Slot      piv.Slot
	Algorithm string
	NotAfter  time.Time
	Subject   string
}

// SlotSummaryOf builds a SlotSummary for cert in slot s.
func SlotSummaryOf(c *piv.Card, s piv.Slot, cert *x509.Certificate) SlotSummary {
	alg := cert.PublicKeyAlgorithm.String()
	if c != nil {
		if k, err := c.KeyFor(s, cert.PublicKey); err == nil {
			alg = k.Algorithm().String()
		}
	}
	return SlotSummary{
		Slot:      s,
		Algorithm: alg,
		NotAfter:  cert.NotAfter.UTC(),
		Subject:   cert.Subject.String(),
	}
}

// SignatureStatus records the result of verifying an issuer signature.
type SignatureStatus struct {
	Valid  bool
	Signer string
	Error  string
}

func (s *SignatureStatus) String() string {
	if s.Valid {
		return "signed by " + s.Signer
	}
	return "does not hold: " + strings.TrimPrefix(s.Error, "piv: ")
}

// CHUIDInfo summarizes the Card Holder Unique Identifier for `piv info`.
type CHUIDInfo struct {
	CardUUID       string
	CardholderUUID string
	FASCN          string
	Expiry         time.Time
	Signed         bool
	Signature      *SignatureStatus
}

// CardInfo summarizes what a card holds without requiring a PIN.
type CardInfo struct {
	Reader         string
	Version        string
	AID            string
	Algorithms     []string
	PINs           []PINStatus
	Fingers        []FingerStatus
	CHUID          *CHUIDInfo
	SecurityObject *SignatureStatus
	Certificates   []SlotSummary
}

// WriteReaders writes the table printed by `piv readers`.
func WriteReaders(w io.Writer, rows []ReaderStatus) error {
	s := sheet.New(w)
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
func WriteAccessRows(s *sheet.Sheet, pins []PINStatus, fingers []FingerStatus) {
	rows := make([][3]string, 0, len(pins)+len(fingers))
	details := false
	for _, p := range pins {
		note := ""
		if p.Primary && len(pins) > 1 {
			note = "asked for first"
		}
		rows = append(rows, [3]string{p.Name, sheet.Tries(p.Verified, p.Blocked, p.Retries), note})
	}
	for _, f := range fingers {
		var note []string
		if f.Finger != 0 {
			note = append(note, FingerName(f.Finger))
		}
		if f.Most > 0 {
			note = append(note, fmt.Sprintf("%d to %d minutiae", f.Least, f.Most))
		}
		rows = append(rows, [3]string{f.Name, sheet.Tries(f.Verified, f.Blocked, f.Retries), strings.Join(note, ", ")})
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
func WriteAccess(w io.Writer, pins []PINStatus, fingers []FingerStatus) error {
	s := sheet.New(w)
	WriteAccessRows(s, pins, fingers)
	return s.Flush()
}

var mainSlots = []piv.Slot{
	piv.SlotAuthentication,
	piv.SlotSignature,
	piv.SlotKeyManagement,
	piv.SlotCardAuthentication,
}

// WriteInfo writes the human-readable card summary for `piv info`.
func WriteInfo(w io.Writer, in *CardInfo, verbose bool) error {
	now := time.Now()
	s := sheet.New(w)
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
		if ch.FASCN != "" {
			s.Row("FASC-N", ch.FASCN)
		}
		about := []string{"not signed"}
		switch {
		case ch.Signature != nil:
			about[0] = ch.Signature.String()
		case ch.Signed:
			about[0] = "signed"
		}
		if !ch.Expiry.IsZero() {
			about = append([]string{sheet.Expiry(ch.Expiry, now)}, about...)
		}
		s.Row("CHUID", strings.Join(about, "; "))
	}
	if in.SecurityObject != nil {
		s.Row("Security Object", in.SecurityObject.String())
	}

	s.Section("Access")
	WriteAccessRows(s, in.PINs, in.Fingers)

	s.Section("Slots")
	s.Header("slot", "purpose", "key", "expires", "subject")
	certs := make(map[piv.Slot]SlotSummary, len(in.Certificates))
	for _, c := range in.Certificates {
		certs[c.Slot] = c
	}
	for sl := range piv.Slots() {
		ref := fmt.Sprintf("%02X", byte(sl))
		c, ok := certs[sl]
		switch {
		case ok:
			s.Row(ref, sl.Name(), c.Algorithm, sheet.ExpiresCell(c.NotAfter, now), c.Subject)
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
