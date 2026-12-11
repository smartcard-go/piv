package piv_test

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
)

// roundTrip puts v on a card, as the administrator, and reads it back with
// Get, the PIN verified for the objects it guards.
func roundTrip[T any, P piv.DataObjectPtr[T]](t *testing.T, v P) *T {
	t.Helper()
	c := administered(t, pivtest.NewCard())
	if err := c.Put(t.Context(), v); err != nil {
		t.Fatal(err)
	}
	if err := c.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte("123456")); err != nil {
		t.Fatal(err)
	}
	got, err := c.Get[T, P](t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestCapabilityContainer(t *testing.T) {
	in := piv.CapabilityContainer{
		CardIdentifier:   append([]byte{0xA0, 0x00, 0x00, 0x01, 0x16}, make([]byte, 16)...),
		ContainerVersion: []byte{0x21},
		GrammarVersion:   []byte{0x21},
		PKCS15:           []byte{0x00},
		DataModel:        piv.DataModelPIV,
	}
	got := roundTrip(t, &in)
	if !bytes.Equal(got.CardIdentifier, in.CardIdentifier) || got.DataModel != piv.DataModelPIV || got.AccessControlRuleTable != nil {
		t.Errorf("Get = %+v", got)
	}
	// Table 9: every element, the empty ones included.
	value, err := in.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	for _, tag := range []tlv.Tag{0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE} {
		if _, ok := tlv.Find(value, tag); !ok {
			t.Errorf("no %v", tag)
		}
	}
	in.CardIdentifier = in.CardIdentifier[:20]
	if _, err := in.MarshalBinary(); !errors.Is(err, piv.ErrLength) {
		t.Errorf("a card identifier of 20 bytes: %v", err)
	}
}

func TestPrintedInformation(t *testing.T) {
	in := piv.PrintedInformation{
		Name:                     "A. Person",
		EmployeeAffiliation:      "Employee",
		Expiry:                   time.Date(2030, time.January, 1, 0, 0, 0, 0, time.UTC),
		AgencyCardSerialNumber:   "12345",
		IssuerIdentification:     "NIST",
		OrganizationAffiliation1: "Department",
	}
	value, err := in.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	// Table 15: the date as YYYYMMMDD.
	if date, _ := tlv.Find(value, 0x04); string(date) != "2030JAN01" {
		t.Errorf("the expiration date is %q", date)
	}
	got := roundTrip(t, &in)
	if *got != in {
		t.Errorf("Get = %+v", got)
	}
	in.IssuerIdentification = "an issuer of more than fifteen bytes"
	if _, err := in.MarshalBinary(); !errors.Is(err, piv.ErrLength) {
		t.Errorf("a long issuer: %v", err)
	}
}

func TestPrintedInformationNeedsThePIN(t *testing.T) {
	card := pivtest.NewCard()
	card.Set(piv.PrintedInformation{Name: "A. Person", Expiry: time.Now()})
	if _, err := selected(t, card).Get[piv.PrintedInformation](t.Context()); !errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
		t.Errorf("Get = %v, want ErrSecurityNotSatisfied", err)
	}
}

func TestKeyHistory(t *testing.T) {
	in := piv.KeyHistory{OnCardCerts: 2, OffCardCerts: 1, OffCardCertURL: "http://example.com/certs.p7c"}
	if got := roundTrip(t, &in); *got != in {
		t.Errorf("Get = %+v", got)
	}
	// Footnote 25.
	for _, bad := range []piv.KeyHistory{
		{OffCardCerts: 1},
		{OffCardCertURL: "http://example.com"},
		{OnCardCerts: 15, OffCardCerts: 6, OffCardCertURL: "x"},
	} {
		if _, err := bad.MarshalBinary(); err == nil {
			t.Errorf("%+v was taken", bad)
		}
	}
}

func TestSecurityObject(t *testing.T) {
	in := piv.SecurityObject{
		Mapping:    []piv.DataGroup{{Number: 1, Container: 0x3000}, {Number: 2, Container: 0x6010}},
		SignedData: []byte{0x30, 0x03, 0x02, 0x01, 0x03},
	}
	value, err := in.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	// §3.1.7: the DG number, then the container ID, most significant byte first.
	if m, _ := tlv.Find(value, 0xBA); !bytes.Equal(m, []byte{0x01, 0x30, 0x00, 0x02, 0x60, 0x10}) {
		t.Errorf("the mapping is % X", m)
	}
	got := roundTrip(t, &in)
	if len(got.Mapping) != 2 || got.Mapping[1] != in.Mapping[1] || !bytes.Equal(got.SignedData, in.SignedData) {
		t.Errorf("Get = %+v", got)
	}
}

func TestBiometricGroup(t *testing.T) {
	in := piv.BiometricGroup{Fingers: 2, BITs: [][]byte{{0x83, 0x01, 0x96}, {0x83, 0x01, 0x97}}}
	got := roundTrip(t, &in)
	if got.Fingers != 2 || len(got.BITs) != 2 || !bytes.Equal(got.BITs[1], in.BITs[1]) {
		t.Errorf("Get = %+v", got)
	}
	value, err := in.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	// Written as read: in 7F61, not 53.
	if !bytes.HasPrefix(value, []byte{0x02, 0x01, 0x02, 0x7F, 0x60}) {
		t.Errorf("% X", value)
	}
}

func TestSecureMessagingSigner(t *testing.T) {
	cert := certificate(t, "content signer")
	in := piv.SecureMessagingSigner{Certificate: cert, IntermediateCVC: []byte{0x5F, 0x29, 0x01, 0x80}}
	got := roundTrip(t, &in)
	if !got.Certificate.Equal(cert) || !bytes.Equal(got.IntermediateCVC, in.IntermediateCVC) {
		t.Errorf("Get = %+v", got)
	}
}

func TestPairingCode(t *testing.T) {
	in := piv.PairingCode{Code: "12345678"}
	if got := roundTrip(t, &in); *got != in {
		t.Errorf("Get = %+v", got)
	}
	for _, bad := range []string{"1234567", "1234567a", "123456789"} {
		if _, err := (piv.PairingCode{Code: bad}).MarshalBinary(); !errors.Is(err, piv.ErrReferenceData) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestABiometricRecordIsKeptAsItIs(t *testing.T) {
	in := piv.FacialImage{Record: []byte("a CBEFF record")}
	if got := roundTrip(t, &in); !bytes.Equal(got.Record, in.Record) {
		t.Errorf("Get = %q", got.Record)
	}
}

func TestDiscoveryAndCHUIDAreDataObjects(t *testing.T) {
	d := piv.Discovery{AID: []byte{0xA0, 0x00, 0x00, 0x03, 0x08}, ApplicationPIN: true, GlobalPIN: true, GlobalPINPrimary: true}
	if got := roundTrip(t, &d); !got.GlobalPINPrimary || !got.GlobalPIN || got.VCI {
		t.Errorf("Discovery = %+v", got)
	}
	ch := piv.CHUID{Expiry: time.Date(2031, 2, 3, 0, 0, 0, 0, time.UTC)}
	ch.CardUUID[0] = 0x42
	if got := roundTrip(t, &ch); got.CardUUID != ch.CardUUID || !got.Expiry.Equal(ch.Expiry) || len(got.FASCN) != 25 {
		t.Errorf("CHUID = %+v", got)
	}
}

// Part 1 table 15 makes the employee affiliation mandatory; a card that
// leaves it out is still read, with what it lacks said.
func TestANonconformingObjectIsReadAndSaidSo(t *testing.T) {
	card := pivtest.NewCard()
	card.SetObject(piv.ObjectPrintedInformation, tlv.Append(tlv.Append(nil, 0x01, []byte("A. Person")), 0x04, []byte("2030JAN01")))
	card.SetObject(piv.ObjectKeyHistory, tlv.Append(nil, 0xC1, []byte{2}))
	c := selected(t, card)
	if err := c.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte("123456")); err != nil {
		t.Fatal(err)
	}
	p, err := c.Get[piv.PrintedInformation](t.Context())
	if err != nil || p.Name != "A. Person" || p.Expiry.Year() != 2030 {
		t.Fatalf("Get = %+v, %v", p, err)
	}
	err = piv.Conformance(p)
	if nc, ok := errors.AsType[*piv.NonconformantError](err); !ok || !errors.Is(err, piv.ErrNonconformant) ||
		len(nc.Problems) != 3 || !strings.Contains(nc.Problems[0], "employee affiliation (02)") {
		t.Errorf("the problems: %v", err)
	}
	kh, err := c.Get[piv.KeyHistory](t.Context())
	if err != nil || kh.OnCardCerts != 2 || !errors.Is(piv.Conformance(kh), piv.ErrNonconformant) {
		t.Errorf("Key History = %+v, %v, %v", kh, err, piv.Conformance(kh))
	}
	// A CHUID with its card UUID alone lacks its FASC-N, expiry and
	// signature.
	guid := make([]byte, 16)
	guid[0] = 0x42
	card.SetObject(piv.ObjectCHUID, tlv.Append(nil, 0x34, guid))
	ch, err := c.CHUID(t.Context())
	if err != nil || ch.CardUUID[0] != 0x42 {
		t.Fatalf("CHUID = %+v, %v", ch, err)
	}
	if nc, ok := errors.AsType[*piv.NonconformantError](piv.Conformance(ch)); !ok || len(nc.Problems) != 3 {
		t.Errorf("the CHUID's problems: %v", piv.Conformance(ch))
	}
	// One made, not read, is as made.
	if err := piv.Conformance(&piv.PrintedInformation{}); err != nil {
		t.Errorf("Conformance of a new object = %v", err)
	}
	// What is written is whole: every element table 15 requires.
	value, err := (piv.PrintedInformation{Name: "A. Person", Expiry: time.Now()}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	for _, tag := range []tlv.Tag{0x01, 0x02, 0x04, 0x05, 0x06, 0xFE} {
		if _, ok := tlv.Find(value, tag); !ok {
			t.Errorf("no %v written", tag)
		}
	}
}

// The expiration date is mandatory, table 15: none is not written as the
// year 1.
func TestPrintedInformationWithoutAnExpiryFails(t *testing.T) {
	if b, err := (piv.PrintedInformation{Name: "A. Person"}).MarshalBinary(); err == nil {
		t.Errorf("MarshalBinary = %q, want an error", b)
	}
}

// How the card stores a certificate: compressed or not.
func TestAStoredCertificate(t *testing.T) {
	cert := certificate(t, "stored")
	card := pivtest.NewCard()
	card.SetCertificate(piv.SlotAuthentication, cert)
	card.SetCompressedCertificate(piv.SlotSignature, cert)
	c := selected(t, card)
	for _, tc := range []struct {
		slot       piv.Slot
		compressed bool
	}{{piv.SlotAuthentication, false}, {piv.SlotSignature, true}} {
		tag, _ := tc.slot.CertificateObject()
		value, err := c.Object(t.Context(), tag)
		if err != nil {
			t.Fatal(err)
		}
		s, err := piv.ParseStoredCertificate(value)
		if err != nil || s.Compressed != tc.compressed {
			t.Fatalf("%v: %+v, %v", tc.slot, s, err)
		}
		if got, err := s.Certificate(); err != nil || !got.Equal(cert) {
			t.Errorf("%v: the certificate: %v", tc.slot, err)
		}
	}
	if _, err := piv.ParseStoredCertificate(nil); !errors.Is(err, piv.ErrEmpty) {
		t.Errorf("an empty object: %v", err)
	}
}

// The PIN usage policy says which PINs the card has, and which to ask for
// first, part 1 §3.3.2.
func TestDiscoveryPINs(t *testing.T) {
	for _, tc := range []struct {
		d    piv.Discovery
		want []piv.Reference
	}{
		{piv.Discovery{ApplicationPIN: true}, []piv.Reference{piv.ApplicationPIN}},
		{piv.Discovery{ApplicationPIN: true, GlobalPIN: true}, []piv.Reference{piv.ApplicationPIN, piv.GlobalPIN}},
		{piv.Discovery{ApplicationPIN: true, GlobalPIN: true, GlobalPINPrimary: true}, []piv.Reference{piv.GlobalPIN, piv.ApplicationPIN}},
	} {
		if got := tc.d.PINs(); !slices.Equal(got, tc.want) {
			t.Errorf("%+v: PINs = %v, want %v", tc.d, got, tc.want)
		}
	}
}

// TestALengthBeyondPart1IsNoted is an element longer than part 1 lets it
// be, as a card may hold one: read, and noted, where writing it is refused.
func TestALengthBeyondPart1IsNoted(t *testing.T) {
	var v []byte
	v = tlv.Append(v, 0x01, []byte("A. Person"))
	v = tlv.Append(v, 0x02, []byte("Employee"))
	v = tlv.Append(v, 0x04, []byte("2032SEP09"))
	v = tlv.Append(v, 0x05, []byte("1234"))
	v = tlv.Append(v, 0x06, []byte("Issuer"))
	v = tlv.Append(v, 0x07, []byte("Gavlegatan 22 113 30 Stockholm")) // 30 bytes, of 20
	v = tlv.Append(v, 0xFE, nil)
	var p piv.PrintedInformation
	if err := p.UnmarshalBinary(v); err != nil {
		t.Fatal(err)
	}
	if p.OrganizationAffiliation1 != "Gavlegatan 22 113 30 Stockholm" {
		t.Errorf("read as %q", p.OrganizationAffiliation1)
	}
	nc, ok := errors.AsType[*piv.NonconformantError](piv.Conformance(&p))
	if !ok || len(nc.Problems) != 1 || nc.Problems[0] != "the organization affiliation (07) is 30 bytes, at most 20" {
		t.Errorf("Conformance = %v", piv.Conformance(&p))
	}
	if _, err := p.MarshalBinary(); !errors.Is(err, piv.ErrLength) {
		t.Errorf("written: %v, want ErrLength", err)
	}

	var c piv.CapabilityContainer
	cc := tlv.Append(tlv.Append(nil, 0xF0, []byte{1, 2, 3}), 0xF5, []byte{0x10})
	if err := c.UnmarshalBinary(cc); err != nil {
		t.Fatal(err)
	}
	if nc, ok := errors.AsType[*piv.NonconformantError](piv.Conformance(&c)); !ok || nc.Problems[0] != "the card identifier (F0) is 3 bytes, not 21" {
		t.Errorf("a card identifier of 3 bytes: %v", piv.Conformance(&c))
	}
}
