package main

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv"
)

const fascnPIVI = "D4E739DA739CED39CE739D836858210842108421C84210C3EB"

// withFASCN is a certificate for key whose subject alternative name holds
// the pivFASC-N, as FIPS 201-3 §4.2.2 has the authentication certificates.
func withFASCN(t *testing.T, key crypto.Signer, fascn []byte) *x509.Certificate {
	t.Helper()
	value, err := asn1.Marshal(fascn)
	if err != nil {
		t.Fatal(err)
	}
	// otherName ::= [0] IMPLICIT SEQUENCE { type-id, value [0] EXPLICIT }
	other, err := asn1.Marshal(struct {
		Type  asn1.ObjectIdentifier
		Value asn1.RawValue
	}{piv.OIDFASCN, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: value}})
	if err != nil {
		t.Fatal(err)
	}
	other[0] = 0xA0 // [0] otherName
	san, err := asn1.Marshal([]asn1.RawValue{{FullBytes: other}})
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:    big.NewInt(5),
		Subject:         pkix.Name{CommonName: "A. Person"},
		NotBefore:       time.Now().Add(-time.Hour),
		NotAfter:        time.Now().Add(time.Hour),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: san}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// TestACertificateIsShownByCertificates is cert-9a, which objects show does
// not take: it points at certificates show.
func TestACertificateIsShownByCertificates(t *testing.T) {
	readers(t)
	_, err := execute(t, "objects", "show", "-r", "Reader 0", "cert-9a")
	if exitCode(err) != exitUsage || reason(err) != "a slot's certificate is shown by piv certificates show 9a" {
		t.Errorf("cert-9a: %v", err)
	}
}

func TestObjectsAreBrokenDown(t *testing.T) {
	card := readers(t)
	fascn, _ := hex.DecodeString(fascnPIVI)
	_, signer, key := newContentSigner(t)
	ch := piv.CHUID{FASCN: fascn, Expiry: time.Date(2032, 9, 9, 0, 0, 0, 0, time.UTC)}
	ch, err := ch.Signed(signer, key, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	card.SetCHUID(ch)
	value, err := ch.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	so, err := piv.NewSecurityObject(map[tlv.Tag][]byte{piv.ObjectCHUID: value}, signer, key, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	card.Set(so)
	card.Set(piv.KeyHistory{OnCardCerts: 3})
	card.SetCertificate(piv.SlotAuthentication, withFASCN(t, ecKey(t), fascn))

	for _, tc := range []struct {
		args []string
		want []string
	}{
		{[]string{"objects", "show", "chuid"}, []string{
			"FASC-N 9999-9999-999999-0-1-0000000000-3-0000-1",
			"issuer signature ECDSA with SHA-256, by CN=content signer",
			"extended key usage id-PIV-content-signing (2.16.840.1.101.3.6.7)",
		}},
		{[]string{"--verbose", "objects", "show", "chuid"}, []string{
			"(OC): commercial enterprise",
			"format CMS SignedData, version 3",
			"content type id-PIV-CHUIDSecurityObject (2.16.840.1.101.3.6.1)",
			"pivSigner-DN (2.16.840.1.101.3.6.5) CN=content signer",
		}},
		{[]string{"objects", "show", "security-object"}, []string{
			"data group 1 container 3000, chuid (5FC102)",
			"SHA-256",
		}},
		{[]string{"--verbose", "objects", "show", "security-object"}, []string{
			"certificates none: the signer's is elsewhere, such as in the CHUID",
		}},
		{[]string{"objects", "show", "discovery"}, []string{
			"PIV application A000000308000010000100 (version 1.0)",
			"application PIN used, asked for first",
			"Global PIN not used",
			"on-card fingerprint not used",
			"PIN and keys over NFC no virtual contact interface",
		}},
		{[]string{"objects", "show", "key-history"}, []string{"retired slots 82 to 84 hold their certificates"}},
		{[]string{"objects", "show", "5fc102"}, []string{"card UUID"}},
		{[]string{"objects", "show", "5fc105"}, []string{ // the certificate of 9A, by its tag
			"slot 9A (PIV authentication)",
			"key usage digital signature",
			"extended key usage client authentication",
			"names FASC-N 9999-9999-999999-0-1-0000000000-3-0000-1",
			"--verbose shows",
		}},
		{[]string{"certificates", "show", "9a"}, []string{"subject CN=A. Person", "validity"}},
		{[]string{"--verbose", "certificates", "show", "9a"}, []string{
			"stored uncompressed",
			"serial 5",
			"organizational category 3 (OC): commercial enterprise",
		}},
		{[]string{"info"}, []string{"FASC-N 9999-9999-999999-0-1-0000000000-3-0000-1"}},
	} {
		out, err := execute(t, tc.args...)
		if err != nil {
			t.Errorf("piv %s: %v", strings.Join(tc.args, " "), err)
			continue
		}
		for _, w := range tc.want {
			if !says(out, w) {
				t.Errorf("piv %s does not say %q:\n%s", strings.Join(tc.args, " "), w, out)
			}
		}
	}
	if _, err := execute(t, "objects", "show", "5fc10a"); exitCode(err) != exitEmpty {
		t.Errorf("an empty slot: %v", err)
	}
}
