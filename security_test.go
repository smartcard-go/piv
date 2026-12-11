package piv_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/smartcard-go/piv"
)

func testContentSigner(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Content Signer"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{piv.OIDContentSigning},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestSecurityObjectRejectsStrippedOrDuplicateMapping(t *testing.T) {
	cert, key := testContentSigner(t)
	objs := map[piv.Tag][]byte{
		piv.ObjectCHUID:      []byte{0x01, 0x02},
		piv.ObjectCapability: []byte{0x03, 0x04},
	}
	so, err := piv.NewSecurityObject(objs, cert, key, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := so.VerifySignature(cert); err != nil {
		t.Fatalf("valid SecurityObject failed: %v", err)
	}

	// Stripping an entry from the unsigned BA Mapping must fail verification.
	stripped := *so
	stripped.Mapping = so.Mapping[:1]
	if _, _, err := stripped.VerifySignature(cert); !errors.Is(err, piv.ErrSignature) {
		t.Fatalf("stripped Mapping = %v, want ErrSignature", err)
	}

	// Empty Mapping must fail verification.
	empty := *so
	empty.Mapping = nil
	if _, _, err := empty.VerifySignature(cert); !errors.Is(err, piv.ErrSignature) {
		t.Fatalf("empty Mapping = %v, want ErrSignature", err)
	}

	// Duplicate entry substituting for a missing DG must fail verification.
	dup := *so
	dup.Mapping = []piv.DataGroup{so.Mapping[0], so.Mapping[0]}
	if _, _, err := dup.VerifySignature(cert); !errors.Is(err, piv.ErrSignature) {
		t.Fatalf("duplicate Mapping = %v, want ErrSignature", err)
	}
}

func TestCHUIDVerifySignatureRejectsNilRoots(t *testing.T) {
	cert, key := testContentSigner(t)
	chuid, err := (piv.CHUID{
		FASCN:  make([]byte, 25),
		Expiry: time.Now().Add(24 * time.Hour),
	}).Signed(cert, key, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := chuid.VerifySignature(x509.VerifyOptions{}); !errors.Is(err, piv.ErrSignature) {
		t.Fatalf("VerifySignature with nil Roots = %v, want ErrSignature", err)
	}
}
