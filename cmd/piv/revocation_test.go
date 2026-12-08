package main

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/smartcard-go/piv"
)

// crlAuthority is a CA that signs certificates and CRLs, and one of its
// card authentication certificates, naming where its CRL is.
func crlAuthority(t *testing.T) (ca, leaf *x509.Certificate, crl func(revoked ...*x509.Certificate) []byte, card func()) {
	t.Helper()
	caKey := ecKey(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CRL CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	ca = must(x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, tmpl, tmpl, caKey.Public(), caKey))))
	key := ecKey(t)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(77), Subject: pkix.Name{CommonName: "card"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		CRLDistributionPoints: []string{"http://crl.example/ca.crl"},
	}
	leaf = must(x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, leafTmpl, ca, key.Public(), caKey))))
	crl = func(revoked ...*x509.Certificate) []byte {
		list := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: time.Now().Add(-time.Hour), NextUpdate: time.Now().Add(time.Hour)}
		for _, c := range revoked {
			list.RevokedCertificateEntries = append(list.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: c.SerialNumber, RevocationTime: time.Now()})
		}
		return must(x509.CreateRevocationList(rand.Reader, list, ca, caKey))
	}
	card = func() {
		c := readers(t)
		c.SetKey(piv.SlotCardAuthentication, key)
		c.SetCertificate(piv.SlotCardAuthentication, leaf)
	}
	return ca, leaf, crl, card
}

func TestRevocation(t *testing.T) {
	ca, leaf, crl, card := crlAuthority(t)
	card()
	roots := rootsFile(t, ca)
	authenticate := func(extra ...string) (string, error) {
		return execute(t, append([]string{"card", "authenticate", "-r", "Reader 0", "--card", "--roots", roots}, extra...)...)
	}

	out, err := authenticate("--crl", file(t, "good.crl", crl()))
	if err != nil || !says(out, "none of the 1 certificates below the root is revoked, by 1 CRLs") {
		t.Errorf("a CRL that revokes nothing: %q, %v", out, err)
	}
	pemCRL := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crl(leaf)})
	if _, err := authenticate("--crl", file(t, "revoked.crl", pemCRL)); !errors.Is(err, errRevoked) || exitCode(err) != exitNotVerified {
		t.Errorf("a revoked card: %v", err)
	}
	_, _, otherCRL, _ := crlAuthority(t)
	if _, err := authenticate("--crl", file(t, "other.crl", otherCRL())); err == nil || !strings.Contains(err.Error(), "no CRL from CN=CRL CA") {
		t.Errorf("another CA's CRL: %v", err)
	}

	fetch := fetchCRL
	t.Cleanup(func() { fetchCRL = fetch })
	var fetched []string
	fetchCRL = func(_ context.Context, url string) ([]byte, error) {
		fetched = append(fetched, url)
		return crl(leaf), nil
	}
	if _, err := authenticate("--fetch-crls"); !errors.Is(err, errRevoked) {
		t.Errorf("a revoked card, its CRL fetched: %v", err)
	}
	if len(fetched) != 1 || fetched[0] != "http://crl.example/ca.crl" {
		t.Errorf("fetched %v", fetched)
	}
}
