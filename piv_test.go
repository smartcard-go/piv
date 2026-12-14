package piv_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/iso7816test"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
)

// certificate is a self-signed certificate for name, long enough that a card
// answers it in more than one piece.
func certificate(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name, Organization: []string{"smartcard-go"}, OrganizationalUnit: []string{"pivtest, which answers in pieces"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if len(der) <= 256 {
		t.Fatalf("a certificate of %d bytes fits in one answer", len(der))
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func selected(t *testing.T, card *pivtest.Card) *piv.Card {
	t.Helper()
	c, err := piv.Select(t.Context(), card)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSelectReadsWhatTheApplicationReports(t *testing.T) {
	app := selected(t, pivtest.NewCard()).Application()
	if app.Version != (piv.Version{Major: 1, Minor: 0}) || app.Version.String() != "1.0" {
		t.Errorf("version %v, want 1.0", app.Version)
	}
	if want := []byte{0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00}; !slices.Equal(app.AID, want) {
		t.Errorf("AID %X, want %X", app.AID, want)
	}
	if len(app.Algorithms) != 0 {
		t.Errorf("algorithms %v from a card that lists none", app.Algorithms)
	}
}

func TestSelectReadsTheAlgorithms(t *testing.T) {
	card := pivtest.NewCard()
	card.SetAlgorithms(piv.RSA2048, piv.ECCP256, piv.ECCP384)
	got := selected(t, card).Application().Algorithms
	if !slices.Equal(got, []piv.Algorithm{piv.RSA2048, piv.ECCP256, piv.ECCP384}) {
		t.Errorf("algorithms %v", got)
	}
	if piv.ECCP256.String() != "ECC P-256" {
		t.Errorf("ECCP256 is named %q", piv.ECCP256)
	}
}

// A card's answer to SELECT, recorded: the template of SP 800-73-4 part 2
// §3.1.1, with no algorithms listed.
func TestSelectOfARecordedCard(t *testing.T) {
	card := iso7816test.NewReplay(iso7816test.Exchange{
		Command:  "00 A4 04 00 09 A0 00 00 03 08 00 00 10 00 00",
		Response: "61 11 4F 06 00 00 10 00 01 00 79 07 4F 05 A0 00 00 03 08 90 00",
	})
	c, err := piv.Select(t.Context(), card)
	if err != nil {
		t.Fatal(err)
	}
	if c.Application().Version.String() != "1.0" {
		t.Errorf("version %v", c.Application().Version)
	}
	if err := card.Done(); err != nil {
		t.Error(err)
	}
}

func TestSelectWithoutAPIVApplication(t *testing.T) {
	card := iso7816test.NewReplay(iso7816test.Exchange{Command: "00 A4 04 00 09 A0 00 00 03 08 00 00 10 00 00", Response: "6A 82"})
	if _, err := piv.Select(t.Context(), card); !errors.Is(err, iso7816.ErrFileNotFound) {
		t.Errorf("Select = %v, want ErrFileNotFound", err)
	}
}

func TestCertificateIsReadAndParsed(t *testing.T) {
	cert := certificate(t, "authentication")
	card := pivtest.NewCard()
	card.SetCertificate(piv.SlotAuthentication, cert)
	got, err := selected(t, card).Certificate(t.Context(), piv.SlotAuthentication)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(cert) {
		t.Error("the certificate read is not the one stored")
	}
}

func TestACompressedCertificateIsInflated(t *testing.T) {
	cert := certificate(t, "compressed")
	card := pivtest.NewCard()
	card.SetCompressedCertificate(piv.SlotSignature, cert)
	got, err := selected(t, card).Certificate(t.Context(), piv.SlotSignature)
	if err != nil || !got.Equal(cert) {
		t.Errorf("Certificate = %v, %v", got, err)
	}
}

func TestAnEmptySlotIsFileNotFound(t *testing.T) {
	_, err := selected(t, pivtest.NewCard()).Certificate(t.Context(), piv.SlotKeyManagement)
	if !errors.Is(err, iso7816.ErrFileNotFound) {
		t.Errorf("Certificate = %v, want ErrFileNotFound", err)
	}
}

func TestCertificatesRangesOverTheSlotsThatHoldOne(t *testing.T) {
	retired3, _ := piv.RetiredSlot(3)
	card := pivtest.NewCard()
	card.SetCertificate(retired3, certificate(t, "retired"))
	card.SetCertificate(piv.SlotCardAuthentication, certificate(t, "card"))
	c := selected(t, card)

	var slots []piv.Slot
	for sc, err := range c.Certificates(t.Context()) {
		if err != nil {
			t.Fatal(err)
		}
		slots = append(slots, sc.Slot)
	}
	if !slices.Equal(slots, []piv.Slot{piv.SlotCardAuthentication, retired3}) {
		t.Errorf("slots %v, want 9E then 84", slots)
	}
	for _, err := range c.Certificates(t.Context()) {
		if err != nil {
			t.Fatal(err)
		}
		break // stopping early must not panic
	}
}

func TestCHUID(t *testing.T) {
	id := uuid.MustParse("3f2504e0-4f89-41d3-9a0c-0305e82c3301")
	card := pivtest.NewCard()
	holder := uuid.MustParse("0b8e0f52-7c3d-4a4e-9a71-6d1c3d5c0f2a")
	card.SetCHUID(piv.CHUID{CardUUID: id, CardholderUUID: holder, Expiry: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)})
	ch, err := selected(t, card).CHUID(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if ch.CardUUID != id || ch.CardholderUUID != holder || len(ch.FASCN) != 25 || ch.Signature != nil {
		t.Errorf("CHUID %+v", ch)
	}
	if ch.Expiry.Format("2006-01-02") != "2030-01-01" {
		t.Errorf("expiry %v", ch.Expiry)
	}
}

func TestANewCardHasNoCHUID(t *testing.T) {
	if _, err := selected(t, pivtest.NewCard()).CHUID(t.Context()); !errors.Is(err, iso7816.ErrFileNotFound) {
		t.Errorf("CHUID = %v, want ErrFileNotFound", err)
	}
}

func TestDiscovery(t *testing.T) {
	d, err := selected(t, pivtest.NewCard()).Discovery(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !d.ApplicationPIN || d.GlobalPIN || d.GlobalPINPrimary {
		t.Errorf("a new card's Discovery Object reads %+v", d)
	}

	card := pivtest.NewCard()
	card.SetObject(piv.ObjectDiscovery, tlv.Append(nil, 0x5F2F, []byte{0x60, 0x20}))
	d, err = selected(t, card).Discovery(t.Context())
	if err != nil || !d.ApplicationPIN || !d.GlobalPIN || !d.GlobalPINPrimary {
		t.Errorf("Discovery = %+v, %v; want both PINs, the Global PIN first", d, err)
	}
}

func TestObjectReadsAnyObject(t *testing.T) {
	card := pivtest.NewCard()
	card.SetObject(piv.ObjectKeyHistory, tlv.Append(nil, 0xC1, []byte{0x02}))
	card.SetObject(0x5FFF10, []byte{0x01, 0x01, 0x2A}) // a tag of the card maker's
	c := selected(t, card)
	raw, err := c.Object(t.Context(), piv.ObjectKeyHistory)
	if err != nil || !slices.Equal(raw, []byte{0xC1, 0x01, 0x02}) {
		t.Errorf("Object = % X, %v", raw, err)
	}
	raw, err = c.Object(t.Context(), 0x5FFF10)
	if err != nil || !slices.Equal(raw, []byte{0x01, 0x01, 0x2A}) {
		t.Errorf("Object of a maker's tag = % X, %v", raw, err)
	}
}

func TestTheBITGroupTemplateComesInItsOwnTag(t *testing.T) {
	card := pivtest.NewCard()
	card.SetObject(piv.ObjectBiometricGroup, tlv.Append(nil, 0x02, []byte{0x01}))
	raw, err := selected(t, card).Object(t.Context(), piv.ObjectBiometricGroup)
	if err != nil || !slices.Equal(raw, []byte{0x02, 0x01, 0x01}) {
		t.Errorf("Object = % X, %v", raw, err)
	}
}

func TestSlots(t *testing.T) {
	var all []piv.Slot
	for s := range piv.Slots() {
		all = append(all, s)
	}
	if len(all) != 24 || all[0] != piv.SlotAuthentication || all[23] != 0x95 {
		t.Errorf("Slots = %v", all)
	}
	if _, ok := piv.RetiredSlot(21); ok {
		t.Error("RetiredSlot(21) exists")
	}
	if s, _ := piv.RetiredSlot(1); s.String() != "82 (retired key management 1)" {
		t.Errorf("retired 1 is %q", s)
	}
}

func TestKeyEstablishmentSlots(t *testing.T) {
	var got []piv.Slot
	for s := range piv.Slots() {
		if s.KeyEstablishment() {
			got = append(got, s)
		}
	}
	all := slices.Collect(piv.KeyEstablishmentSlots())
	if !slices.Equal(got, all) || len(all) != 21 || all[0] != piv.SlotKeyManagement || all[1] != 0x82 || all[20] != 0x95 {
		t.Errorf("KeyEstablishmentSlots = %v", all)
	}
	for _, s := range []piv.Slot{piv.SlotAuthentication, piv.SlotSignature, piv.SlotCardAuthentication} {
		if s.KeyEstablishment() {
			t.Errorf("%v establishes keys", s)
		}
	}
}

// Part 2 §3.2.4 and §3.3.2: each of the 24 slots signs or establishes keys,
// never both; and a key is generated in the four PIV slots alone.
func TestSlotRules(t *testing.T) {
	var signing, generation []piv.Slot
	for s := range piv.Slots() {
		if s.Signing() == s.KeyEstablishment() {
			t.Errorf("%v signs %v, establishes keys %v", s, s.Signing(), s.KeyEstablishment())
		}
		if s.Signing() {
			signing = append(signing, s)
		}
		if s.Generation() {
			generation = append(generation, s)
		}
	}
	if !slices.Equal(signing, []piv.Slot{piv.SlotAuthentication, piv.SlotSignature, piv.SlotCardAuthentication}) {
		t.Errorf("the signing slots: %v", signing)
	}
	if !slices.Equal(generation, []piv.Slot{piv.SlotAuthentication, piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuthentication}) {
		t.Errorf("the generation slots: %v", generation)
	}
	for _, s := range []piv.Slot{piv.SlotAdministration, piv.SlotSecureMessaging} {
		if s.Signing() || s.KeyEstablishment() || s.Generation() {
			t.Errorf("%v is given to a key operation", s)
		}
	}
}

func TestSlotText(t *testing.T) {
	for text, want := range map[string]piv.Slot{
		"9a": piv.SlotAuthentication, "9A": piv.SlotAuthentication, "0x9c": piv.SlotSignature,
		"authentication": piv.SlotAuthentication, "key-management": piv.SlotKeyManagement,
		"card-authentication": piv.SlotCardAuthentication, "retired-20": 0x95, "82": 0x82,
	} {
		var s piv.Slot
		if err := s.UnmarshalText([]byte(text)); err != nil || s != want {
			t.Errorf("%q: %v, %v; want %v", text, s, err, want)
		}
	}
	for _, text := range []string{"", "9b", "retired-0", "retired-21", "ff", "pin"} {
		var s piv.Slot
		if err := s.UnmarshalText([]byte(text)); err == nil {
			t.Errorf("%q parsed as %v", text, s)
		}
	}
	if b, _ := piv.SlotSignature.MarshalText(); string(b) != "9C" {
		t.Errorf("MarshalText = %s", b)
	}
}

func TestNamesAndAlgorithms(t *testing.T) {
	retired, _ := piv.RetiredSlot(3)
	for _, tc := range []struct {
		got, want string
	}{
		{piv.SlotAuthentication.Name(), "PIV authentication"},
		{retired.Name(), "retired key management 3"},
		{piv.Slot(0x05).Name(), "05"},
		{piv.SlotAuthentication.String(), "9A (PIV authentication)"},
		{piv.Slot(0x05).String(), "05"},
		{piv.ApplicationPIN.Name(), "application PIN"},
		{piv.PrimaryFingerOCC.Name(), "primary finger OCC"},
		{piv.Reference(0x42).Name(), "key reference 42"},
		{piv.ApplicationPIN.String(), "application PIN (80)"},
		{piv.Reference(0x42).String(), "key reference 42"},
		{piv.ECCP256.String(), "ECC P-256"},
		{piv.RSA2048.String(), "RSA 2048"},
		{piv.Algorithm(0x99).String(), "99"},
	} {
		if tc.got != tc.want {
			t.Errorf("got %q, want %q", tc.got, tc.want)
		}
	}
}

func TestConformanceIsSafeAndDoesNotDuplicatePrefix(t *testing.T) {
	var ch piv.CHUID
	// Non-16-byte Cardholder UUID (tag 0x36) should be noted in Conformance.
	raw := []byte{
		0x30, 25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0x34, 16, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
		0x35, 8, '2', '0', '3', '0', '0', '1', '0', '1',
		0x36, 4, 1, 2, 3, 4,
		0xFE, 0,
	}
	if err := ch.UnmarshalBinary(raw); err != nil {
		t.Fatalf("UnmarshalBinary: %v", err)
	}
	err1 := piv.Conformance(&ch)
	if err1 == nil {
		t.Fatal("expected nonconformance for 4-byte cardholder UUID")
	}
	if !strings.HasPrefix(err1.Error(), "piv: ") || strings.Count(err1.Error(), "piv:") != 1 {
		t.Errorf("Conformance error = %q, want single piv: prefix", err1)
	}
	nc1, ok := errors.AsType[*piv.NonconformantError](err1)
	if !ok || len(nc1.Problems) == 0 {
		t.Fatalf("Conformance = %v, want *NonconformantError", err1)
	}
	orig := nc1.Problems[0]
	nc1.Problems[0] = "mutated"
	err2 := piv.Conformance(&ch)
	nc2, _ := errors.AsType[*piv.NonconformantError](err2)
	if nc2.Problems[0] != orig {
		t.Errorf("mutating returned Problems affected subsequent Conformance call: got %q, want %q", nc2.Problems[0], orig)
	}
}

func TestNilAndInvalidInputGuards(t *testing.T) {
	ctx := t.Context()
	card := pivtest.NewCard()
	c := selected(t, card)

	// Nil / incomplete public keys in KeyFor.
	for _, pub := range []crypto.PublicKey{
		(*rsa.PublicKey)(nil),
		&rsa.PublicKey{},
		(*ecdsa.PublicKey)(nil),
		&ecdsa.PublicKey{},
	} {
		if _, err := c.KeyFor(piv.SlotSignature, pub); err == nil {
			t.Errorf("KeyFor(%#v) succeeded", pub)
		}
	}

	// Zero-hash RSA PSSOptions in Key.Sign.
	rsaKey, _ := card.GenerateKey(piv.SlotCardAuthentication, piv.RSA2048)
	key, err := c.KeyFor(piv.SlotCardAuthentication, rsaKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	digest := make([]byte, 32)
	if _, err := key.Sign(ctx, digest, &rsa.PSSOptions{}); err == nil {
		t.Error("Key.Sign with zero-hash PSSOptions succeeded")
	}

	// Nil peer in Key.ECDH.
	ecKey, _ := card.GenerateKey(piv.SlotKeyManagement, piv.ECCP256)
	kmKey, err := c.KeyFor(piv.SlotKeyManagement, ecKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kmKey.ECDH(ctx, nil); err == nil {
		t.Error("Key.ECDH(nil) succeeded")
	}

	// Nil certificate in PutCertificate / PutCompressedCertificate.
	if err := c.PutCertificate(ctx, piv.SlotAuthentication, nil); err == nil {
		t.Error("PutCertificate(nil) succeeded")
	}
	if err := c.PutCompressedCertificate(ctx, piv.SlotAuthentication, nil); err == nil {
		t.Error("PutCompressedCertificate(nil) succeeded")
	}

	// Nil inputs to CVC helpers and SignBiometric.
	if _, err := piv.NewCVC(nil, rsaKey); err == nil {
		t.Error("NewCVC(nil, signer) succeeded")
	}
	if _, err := piv.NewCVC(&piv.CVC{}, nil); err == nil {
		t.Error("NewCVC(tmpl, nil) succeeded")
	}
	if _, err := piv.NewCVC(&piv.CVC{}, rsaKey); err == nil {
		t.Error("NewCVC with nil PublicKey succeeded")
	}
	if got := (&piv.CVC{}).Suite(); got != 0 {
		t.Errorf("CVC.Suite() with nil PublicKey = %v, want 0", got)
	}
	if err := (&piv.CVC{}).CheckSignatureFrom(nil); err == nil {
		t.Error("CVC.CheckSignatureFrom(nil) succeeded")
	}
	if got := piv.IntermediateSubjectID(nil); got != nil {
		t.Errorf("IntermediateSubjectID(nil) = %x, want nil", got)
	}
	if err := piv.SignBiometric(nil, piv.CHUID{}, nil, rsaKey, crypto.SHA256); err == nil {
		t.Error("SignBiometric(nil) succeeded")
	}

	// Nil option in piv.Do is ignored safely.
	if _, err := piv.Do(ctx, card, func(*piv.Card) (struct{}, error) { return struct{}{}, nil }, nil); err != nil {
		t.Errorf("Do with nil Option: %v", err)
	}

	// VerifyFinger with invalid length fails before sending any APDU.
	sent := 0
	spy := transmitFunc(func(ctx context.Context, cmd []byte) ([]byte, error) {
		sent++
		return card.Transmit(ctx, cmd)
	})
	sc, err := piv.Select(ctx, spy)
	if err != nil {
		t.Fatal(err)
	}
	sent = 0
	if err := sc.VerifyFinger(ctx, piv.PrimaryFingerOCC, []byte{1, 2}); !errors.Is(err, piv.ErrReferenceData) || sent != 0 {
		t.Errorf("VerifyFinger invalid length = %v (sent %d APDUs), want ErrReferenceData and 0 APDUs", err, sent)
	}
}

func TestSlotOfObjectAndStoredCertAndObjectHashes(t *testing.T) {
	for s := range piv.Slots() {
		tag, ok := s.CertificateObject()
		if !ok {
			t.Fatalf("slot %v has no certificate object", s)
		}
		got, ok := piv.SlotOfObject(tag)
		if !ok || got != s {
			t.Errorf("SlotOfObject(%v) = (%v, %v), want (%v, true)", tag, got, ok, s)
		}
	}
	if _, ok := piv.SlotOfObject(piv.ObjectCHUID); ok {
		t.Error("SlotOfObject(ObjectCHUID) unexpectedly matched a slot")
	}

	ctx := t.Context()
	card := pivtest.NewCard()
	cert := certificate(t, "alice")
	c := selected(t, card)
	if err := c.AuthenticateAdministrator(ctx, piv.AES128, pivtest.DefaultAdministrationKey); err != nil {
		t.Fatal(err)
	}
	if err := c.PutCompressedCertificate(ctx, piv.SlotAuthentication, cert); err != nil {
		t.Fatal(err)
	}
	stored, err := c.StoredCertificate(ctx, piv.SlotAuthentication)
	if err != nil || !stored.Compressed {
		t.Fatalf("StoredCertificate = %+v, %v", stored, err)
	}
	gotCert, err := stored.Certificate()
	if err != nil || !gotCert.Equal(cert) {
		t.Fatalf("stored.Certificate() = %v, %v", gotCert, err)
	}

	if _, err := c.VerifyObjectHashes(ctx, 0, nil); !errors.Is(err, piv.ErrSignature) {
		t.Errorf("VerifyObjectHashes(0) = %v, want ErrSignature", err)
	}
}
