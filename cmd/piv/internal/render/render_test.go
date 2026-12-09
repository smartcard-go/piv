package render_test

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/biometric"
	"github.com/smartcard-go/piv/cmd/piv/internal/render"
)

func TestSheetHeaderDoesNotMutateCallerSlice(t *testing.T) {
	cols := []string{"slot", "purpose"}
	var buf bytes.Buffer
	s := render.NewSheet(&buf)
	s.Section("Slots")
	s.Header(cols...)
	s.Row("9A", "PIV authentication")
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if cols[0] != "slot" || cols[1] != "purpose" {
		t.Errorf("Header mutated caller slice: %v", cols)
	}
	if !strings.Contains(buf.String(), "SLOT") || !strings.Contains(buf.String(), "PURPOSE") {
		t.Errorf("unexpected output:\n%s", buf.String())
	}
}

func TestWriteTreeVerboseAndHiddenCount(t *testing.T) {
	nodes := []render.Node{
		render.Leaf("top", "visible"),
		render.Detailed(render.Leaf("secret", "detail")),
	}
	var quiet bytes.Buffer
	if err := render.WriteTree(&quiet, nodes, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(quiet.String(), "detail") || !strings.Contains(quiet.String(), "--verbose shows 1 more lines") {
		t.Errorf("quiet tree:\n%s", quiet.String())
	}
	var verbose bytes.Buffer
	if err := render.WriteTree(&verbose, nodes, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(verbose.String(), "detail") || strings.Contains(verbose.String(), "--verbose shows") {
		t.Errorf("verbose tree:\n%s", verbose.String())
	}
}

func TestObjectNameOIDsAndFormattingHelpers(t *testing.T) {
	for tag, want := range map[tlv.Tag]string{
		piv.ObjectCapability:            "capability",
		piv.ObjectCHUID:                 "chuid",
		piv.ObjectFingerprints:          "fingerprints",
		piv.ObjectSecurityObject:        "security-object",
		piv.ObjectFacialImage:           "facial-image",
		piv.ObjectPrintedInformation:    "printed-information",
		piv.ObjectDiscovery:             "discovery",
		piv.ObjectKeyHistory:            "key-history",
		piv.ObjectIrisImages:            "iris-images",
		piv.ObjectBiometricGroup:        "biometric-group",
		piv.ObjectSecureMessagingSigner: "sm-signer",
		piv.ObjectPairingCode:           "pairing-code",
		0x5FC1FF:                        "5FC1FF",
	} {
		if got := render.ObjectName(tag); got != want {
			t.Errorf("ObjectName(%v) = %q, want %q", tag, got, want)
		}
	}
	if !render.IsZero(nil) || !render.IsZero([]byte{0, 0}) || render.IsZero([]byte{0, 1}) {
		t.Error("IsZero mismatch")
	}
	if render.HexOf(nil) != "-" || render.HexOf([]byte{0xab, 0x01}) != "AB01" {
		t.Error("HexOf mismatch")
	}
	if render.DateOf(time.Time{}) != "-" {
		t.Error("DateOf zero mismatch")
	}
	if got := render.OIDName(piv.OIDFASCN); !strings.Contains(got, "pivFASC-N") {
		t.Errorf("OIDName = %q", got)
	}
	if got := render.ShortOIDName(asn1.ObjectIdentifier{1, 2, 3, 4}); got != "1.2.3.4" {
		t.Errorf("ShortOIDName unknown = %q", got)
	}
	if got := render.FingerName(0x01 | 0x08); got != "right index finger" {
		t.Errorf("FingerName = %q", got)
	}
	if got := render.FingerName(0xFF); got != "finger FF" {
		t.Errorf("FingerName unknown = %q", got)
	}
}

func TestTriesExpiryAndConformance(t *testing.T) {
	one, three := 1, 3
	if render.Tries(true, false, &three) != "verified" ||
		render.Tries(false, true, &three) != "blocked" ||
		render.Tries(false, false, nil) != "" ||
		render.Tries(false, false, &one) != "1 try left" ||
		render.Tries(false, false, &three) != "3 tries left" {
		t.Error("Tries formatting mismatch")
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	if !strings.HasPrefix(render.Expiry(now.Add(-time.Hour), now), "expired ") {
		t.Error("expired mismatch")
	}
	if !strings.Contains(render.Expiry(now.Add(2*time.Hour), now), "today") {
		t.Error("today mismatch")
	}
	if !strings.Contains(render.ExpiresCell(now.Add(5*24*time.Hour), now), "in 5 days") {
		t.Error("5 days mismatch")
	}
	if render.ExpiresCell(now.Add(90*24*time.Hour), now) != "2026-08-30" {
		t.Error("far expiry mismatch")
	}
	var buf bytes.Buffer
	if err := render.WriteConformance(&buf, errors.New("plain")); err != nil || buf.Len() != 0 {
		t.Errorf("non-conformance error wrote %q, %v", buf.String(), err)
	}
	nc := &piv.NonconformantError{Problems: []string{"missing CHUID"}}
	if err := render.WriteConformance(&buf, nc); err != nil || !strings.Contains(buf.String(), "- Missing CHUID") {
		t.Errorf("conformance output = %q, %v", buf.String(), err)
	}
}

func testCertAndKey(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("https://example.test/id")
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(0x1A),
		Subject:               pkix.Name{CommonName: "Alice"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyAgreement,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageEmailProtection},
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{piv.OIDCardAuth},
		EmailAddresses:        []string{"alice@example.test"},
		DNSNames:              []string{"alice.example.test"},
		URIs:                  []*url.URL{u},
		OCSPServer:            []string{"http://ocsp.example.test"},
		CRLDistributionPoints: []string{"http://crl.example.test/ca.crl"},
		SubjectKeyId:          []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, k
}

func TestDescribeObjectsAndCertificate(t *testing.T) {
	cert, key := testCertAndKey(t)
	fascn := piv.FASCN{
		AgencyCode: "1234", SystemCode: "5678", CredentialNumber: "123456",
		CredentialSeries: "1", CredentialIssue: "1", PersonIdentifier: "0000000001",
		OrgCategory: "1", OrgIdentifier: "1234", Association: "1",
	}
	fb, err := fascn.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	chuid := &piv.CHUID{FASCN: fb, CardUUID: uuid.New(), Expiry: time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC)}
	disc := &piv.Discovery{AID: []byte{0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00}, ApplicationPIN: true, GlobalPIN: true, GlobalPINPrimary: true, OnCardComparison: true, VCI: true}
	capObj := &piv.CapabilityContainer{CardIdentifier: make([]byte, 21), DataModel: piv.DataModelPIV}
	printed := &piv.PrintedInformation{Name: "Alice", OrganizationAffiliation1: "Org"}
	hist := &piv.KeyHistory{OnCardCerts: 2, OffCardCerts: 1, OffCardCertURL: "https://example.test"}
	secObj := &piv.SecurityObject{Mapping: []piv.DataGroup{{Number: 1, Container: 0x3000}}}
	bitGroup := &piv.BiometricGroup{Fingers: 1, BITs: [][]byte{{0x7F, 0x60, 0x00}}}
	smSigner := &piv.SecureMessagingSigner{Certificate: cert}
	pair := &piv.PairingCode{Code: "12345678"}

	for _, obj := range []any{chuid, disc, capObj, printed, hist, secObj, bitGroup, smSigner, pair} {
		var buf bytes.Buffer
		if err := render.WriteTree(&buf, render.DescribeObject(obj), true); err != nil || buf.Len() == 0 {
			t.Errorf("DescribeObject(%T): %v", obj, err)
		}
	}
	if render.DescribeObject("unknown") != nil {
		t.Error("unknown object returned nodes")
	}

	var buf bytes.Buffer
	nodes := render.DescribeCertificateObject(piv.SlotAuthentication, &piv.StoredCertificate{Compressed: true, Data: []byte{1, 2}, MSCUID: []byte{3, 4}}, cert, nil)
	if err := render.WriteTree(&buf, nodes, true); err != nil || !strings.Contains(buf.String(), "gzip-compressed") {
		t.Errorf("DescribeCertificateObject:\n%s (%v)", buf.String(), err)
	}
	_ = key
}

func TestDescribeCVC(t *testing.T) {
	cert, key := testCertAndKey(t)
	smKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := piv.IssuerID(cert.SubjectKeyId)
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	cvc, err := piv.NewCVC(&piv.CVC{IssuerID: issuer, SubjectID: id[:], PublicKey: smKey.PublicKey(), Role: piv.CVCRoleCard}, key)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := render.WriteTree(&buf, []render.Node{render.DescribeCVC("card CVC", cvc)}, true); err != nil || !strings.Contains(buf.String(), "cipher suite 2") {
		t.Errorf("DescribeCVC:\n%s (%v)", buf.String(), err)
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaCert := &x509.Certificate{PublicKey: &rsaKey.PublicKey}
	icvc, err := piv.NewCVC(&piv.CVC{IssuerID: issuer, SubjectID: issuer[:], PublicKey: smKey.PublicKey(), Role: piv.CVCRoleRoot}, rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	elem, _, err := tlv.Decode(icvc.Raw)
	if err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if err := render.WriteTree(&buf, []render.Node{render.DescribeIntermediateCVC(elem.Value, rsaCert)}, true); err != nil || !strings.Contains(buf.String(), "verifies") {
		t.Errorf("DescribeIntermediateCVC:\n%s (%v)", buf.String(), err)
	}
}

func TestDescribeSignedData(t *testing.T) {
	cert, key := testCertAndKey(t)
	signed, err := cms.Sign([]byte("chuid"), cert, key, cms.SignOptions{
		Hash:        crypto.SHA256,
		ContentType: piv.OIDCHUIDSecurityObject,
		Detached:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := render.WriteTree(&buf, []render.Node{render.DescribeSignedData("sig", signed)}, true); err != nil || !strings.Contains(buf.String(), "ECDSA") {
		t.Errorf("DescribeSignedData:\n%s (%v)", buf.String(), err)
	}
}

func TestWriteTablesAndInfo(t *testing.T) {
	cert, _ := testCertAndKey(t)
	certJSON := render.CertificateOf(nil, piv.SlotAuthentication, cert, true)
	if certJSON.Slot != "9A" || !strings.Contains(certJSON.PEM, "BEGIN CERTIFICATE") {
		t.Errorf("CertificateOf = %+v", certJSON)
	}

	three := 3
	info := &render.InfoJSON{
		Reader:     "Reader 0",
		Version:    "1.0",
		AID:        "a000000308",
		Algorithms: []string{"ECCP256"},
		PINs:       []render.PINJSON{{Name: "application PIN", Primary: true, Retries: &three}},
		Fingers:    []render.OCCJSON{{Name: "primary finger", Finger: 0x09, Least: 5, Most: 40, Retries: &three}},
		CHUID: &render.CHUIDJSON{
			CardUUID:       uuid.New().String(),
			CardholderUUID: uuid.New().String(),
			FASCNFields:    &render.FASCNJSON{FASCN: piv.FASCN{AgencyCode: "1234", SystemCode: "5678", CredentialNumber: "123456"}},
			Expiry:         "2030-01-01",
			Signature:      &render.SignatureJSON{Valid: true, Signer: "CN=CA"},
		},
		SecurityObject: &render.SignatureJSON{Valid: false, Error: "piv: untrusted"},
		Certificates:   []render.CertificateJSON{certJSON},
	}
	if b, err := json.Marshal(info); err != nil || !strings.Contains(string(b), `"AgencyCode":"1234"`) {
		t.Errorf("InfoJSON marshal = %s, %v", b, err)
	}
	var buf bytes.Buffer
	if err := render.WriteInfo(&buf, info, true); err != nil || !strings.Contains(buf.String(), "PIV AID") {
		t.Errorf("WriteInfo:\n%s (%v)", buf.String(), err)
	}
	buf.Reset()
	if err := render.WriteReaders(&buf, []render.ReaderJSON{{Index: 0, Reader: "R0", PIV: "1.0"}, {Index: 1, Reader: "R1", Status: "no card"}}); err != nil || !strings.Contains(buf.String(), "PIV card") {
		t.Errorf("WriteReaders:\n%s (%v)", buf.String(), err)
	}
	buf.Reset()
	if err := render.WriteAccess(&buf, &render.AccessJSON{PINs: info.PINs, Fingers: info.Fingers}); err != nil || !strings.Contains(buf.String(), "right index finger") {
		t.Errorf("WriteAccess:\n%s (%v)", buf.String(), err)
	}
	buf.Reset()
	if err := render.WriteObjects(&buf, []render.ObjectJSON{{Tag: "5FC102", Name: "chuid", Status: "present", Size: 50}, {Tag: "5FC109", Name: "printed", Status: "guarded"}, {Tag: "5FC10C", Name: "key-history", Status: "empty"}}); err != nil || !strings.Contains(buf.String(), "PIN protected") {
		t.Errorf("WriteObjects:\n%s (%v)", buf.String(), err)
	}
	buf.Reset()
	if err := render.WriteChecked(&buf, []*render.CheckedJSON{{Object: "chuid", Present: true, SignatureJSON: render.SignatureJSON{Valid: true, Signer: "CN=CA"}, Hashes: []string{"chuid"}}, {Object: "iris", Present: false}}); err != nil || !strings.Contains(buf.String(), "hashes match") {
		t.Errorf("WriteChecked:\n%s (%v)", buf.String(), err)
	}
}

func TestDescribeRecordMinutiaeAndWrite(t *testing.T) {
	m := &biometric.Minutiae{
		Width: 256, Height: 256, ResolutionX: 197, ResolutionY: 197,
		Views: []biometric.FingerView{{
			Position: 2, Impression: 0, Quality: 80,
			Minutiae: []biometric.Minutia{{Type: 1, X: 10, Y: 20, Angle: 30, Quality: 90}},
		}},
	}
	data, err := m.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	rec := &biometric.Record{
		Header: biometric.Header{
			FormatOwner: biometric.OwnerINCITS,
			FormatType:  biometric.FormatMinutiae,
			Created:     time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC),
			ValidFrom:   time.Date(2025, 1, 2, 0, 0, 0, 0, time.UTC),
			ValidUntil:  time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC),
			Quality:     -2,
			Creator:     "test-issuer",
		},
		Data: data,
	}
	raw, err := rec.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	desc, err := render.DescribeRecord("fingerprints", raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(desc.Fingers) != 1 || desc.Fingers[0].Position != "right index finger" {
		t.Fatalf("unexpected fingers: %+v", desc.Fingers)
	}
	var buf bytes.Buffer
	if err := desc.Write(&buf); err != nil || !strings.Contains(buf.String(), "not computed") || !strings.Contains(buf.String(), "right index finger") {
		t.Errorf("RecordJSON.Write:\n%s (%v)", buf.String(), err)
	}
}
