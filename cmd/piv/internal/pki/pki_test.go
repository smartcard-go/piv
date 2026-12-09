package pki_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/smartcard-go/piv/cmd/piv/internal/clierr"
	"github.com/smartcard-go/piv/cmd/piv/internal/pki"
)

func TestParseName(t *testing.T) {
	for _, s := range []string{"CN=x", `CN=a\,b,OU=c,O=d,C=SE`, "SERIALNUMBER=7,L=Here,ST=There"} {
		n, err := pki.ParseName(s)
		if err != nil || n.String() != s {
			t.Errorf("%q: %q, %v", s, n.String(), err)
		}
	}
	n, err := pki.ParseName("UID=jdoe,DC=example,DC=com")
	if err != nil || len(n.ExtraNames) != 3 || n.ExtraNames[0].Value != "com" || n.ExtraNames[2].Value != "jdoe" {
		t.Errorf("UID and DC: %+v, %v", n.ExtraNames, err)
	}
	for _, s := range []string{"", "CN", "XX=y", "CN=x,", "--compress"} {
		if _, err := pki.ParseName(s); clierr.ExitCode(err) != clierr.ExitUsage {
			t.Errorf("%q: %v", s, err)
		}
	}
}

func testCRLAuthority(t *testing.T) (ca, leaf *x509.Certificate, caKey *ecdsa.PrivateKey, makeCRL func(...*x509.Certificate) []byte) {
	t.Helper()
	var err error
	caKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CRL CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(77), Subject: pkix.Name{CommonName: "card"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		CRLDistributionPoints: []string{"http://crl.example/ca.crl"},
		OCSPServer:            []string{"http://ocsp.example/"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err = x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	makeCRL = func(revoked ...*x509.Certificate) []byte {
		list := &x509.RevocationList{
			Number:     big.NewInt(1),
			ThisUpdate: time.Now().Add(-time.Hour),
			NextUpdate: time.Now().Add(time.Hour),
		}
		for _, c := range revoked {
			list.RevokedCertificateEntries = append(list.RevokedCertificateEntries, x509.RevocationListEntry{
				SerialNumber:   c.SerialNumber,
				RevocationTime: time.Now(),
			})
		}
		b, err := x509.CreateRevocationList(rand.Reader, list, ca, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return ca, leaf, caKey, makeCRL
}

func TestCheckRevocation(t *testing.T) {
	ca, leaf, _, makeCRL := testCRLAuthority(t)
	writeTemp := func(name string, data []byte) string {
		p := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	chains := [][]*x509.Certificate{{leaf, ca}}

	res, err := pki.CheckRevocation(t.Context(), chains, pki.RevocationOptions{CRLFiles: []string{writeTemp("good.crl", makeCRL())}})
	if err != nil || res.Checked != 1 || res.CRLs != 1 {
		t.Errorf("good CRL = %+v, %v", res, err)
	}

	pemCRL := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: makeCRL(leaf)})
	if _, err := pki.CheckRevocation(t.Context(), chains, pki.RevocationOptions{CRLFiles: []string{writeTemp("revoked.crl", pemCRL)}}); !errors.Is(err, clierr.ErrRevoked) {
		t.Errorf("revoked CRL = %v, want ErrRevoked", err)
	}

	var fetched []string
	fetch := func(_ context.Context, url string) ([]byte, error) {
		fetched = append(fetched, url)
		return makeCRL(leaf), nil
	}
	if _, err := pki.CheckRevocation(t.Context(), chains, pki.RevocationOptions{FetchCRLs: true, FetchCRL: fetch}); !errors.Is(err, clierr.ErrRevoked) || len(fetched) != 1 || fetched[0] != "http://crl.example/ca.crl" {
		t.Errorf("fetched CRL = %v (fetched %v)", err, fetched)
	}

	if _, err := pki.CheckRevocation(t.Context(), nil, pki.RevocationOptions{CRLFiles: []string{writeTemp("x.crl", makeCRL())}}); err == nil || !strings.Contains(err.Error(), "no path") {
		t.Errorf("no chains = %v", err)
	}
}

func TestCheckRevocationOCSP(t *testing.T) {
	ca, leaf, caKey, _ := testCRLAuthority(t)
	chains := [][]*x509.Certificate{{leaf, ca}}
	makeOCSP := func(status int, nextUpdate time.Time) []byte {
		b, err := ocsp.CreateResponse(ca, ca, ocsp.Response{
			Status:       status,
			SerialNumber: leaf.SerialNumber,
			ThisUpdate:   time.Now().Add(-time.Hour),
			NextUpdate:   nextUpdate,
			RevokedAt:    time.Now().Add(-time.Minute),
		}, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	good := makeOCSP(ocsp.Good, time.Now().Add(time.Hour))
	res, err := pki.CheckRevocation(t.Context(), chains, pki.RevocationOptions{
		OCSP:      true,
		FetchOCSP: func(_ context.Context, _ string, _ []byte) ([]byte, error) { return good, nil },
	})
	if err != nil || res.Checked != 1 || res.OCSP != 1 {
		t.Errorf("good OCSP = %+v, %v", res, err)
	}

	for name, body := range map[string][]byte{
		"revoked": makeOCSP(ocsp.Revoked, time.Now().Add(time.Hour)),
		"unknown": makeOCSP(ocsp.Unknown, time.Now().Add(time.Hour)),
		"stale":   makeOCSP(ocsp.Good, time.Now().Add(-time.Minute)),
	} {
		_, err := pki.CheckRevocation(t.Context(), chains, pki.RevocationOptions{
			OCSP:      true,
			FetchOCSP: func(_ context.Context, _ string, _ []byte) ([]byte, error) { return body, nil },
		})
		if !errors.Is(err, clierr.ErrRevoked) {
			t.Errorf("OCSP %s = %v, want ErrRevoked", name, err)
		}
	}

	noURL := *leaf
	noURL.OCSPServer = nil
	if _, err := pki.CheckRevocation(t.Context(), [][]*x509.Certificate{{&noURL, ca}}, pki.RevocationOptions{OCSP: true}); !errors.Is(err, clierr.ErrRevoked) {
		t.Errorf("OCSP without URL = %v, want ErrRevoked", err)
	}
}

func TestReadCertificatePublicKeyAndCertPool(t *testing.T) {
	ca, leaf, _, _ := testCRLAuthority(t)
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	derPath := write("leaf.der", leaf.Raw)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	pemPath := write("leaf.pem", pemBytes)
	caPath := write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))
	spki, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := write("leaf.pub", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))
	badPath := write("bad.pem", []byte("not pem"))

	if got, err := pki.ReadCertificate(derPath); err != nil || !got.Equal(leaf) {
		t.Errorf("ReadCertificate(DER) = %v", err)
	}
	if got, err := pki.ReadCertificate(pemPath); err != nil || !got.Equal(leaf) {
		t.Errorf("ReadCertificate(PEM) = %v", err)
	}
	if _, err := pki.ReadPublicKey(pubPath); err != nil {
		t.Errorf("ReadPublicKey(PUBLIC KEY) = %v", err)
	}
	if _, err := pki.ReadPublicKey(pemPath); err != nil {
		t.Errorf("ReadPublicKey(CERTIFICATE) = %v", err)
	}
	if _, err := pki.ReadPublicKey(badPath); err == nil {
		t.Error("ReadPublicKey accepted non-PEM")
	}
	if _, err := pki.ReadECDHPublicKey(pubPath); err != nil {
		t.Errorf("ReadECDHPublicKey(ECC) = %v", err)
	}
	if opts, err := pki.VerifyOptions(caPath, pemPath); err != nil || opts.Roots == nil || opts.Intermediates == nil {
		t.Errorf("VerifyOptions = %+v, %v", opts, err)
	}
	if _, err := pki.CertPool(badPath); err == nil {
		t.Error("CertPool accepted non-PEM")
	}
}

func TestReadECDHRejectsRSAAndVerifySignature(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "rsa.pub")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := pki.ReadECDHPublicKey(p); clierr.ExitCode(err) != clierr.ExitUsage {
		t.Errorf("ReadECDHPublicKey(RSA) = %v, want usage error", err)
	}

	digest := sha256.Sum256([]byte("hello"))
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecSig, err := ecdsa.SignASN1(rand.Reader, ecKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := pki.VerifySignature(&ecKey.PublicKey, crypto.SHA256, digest[:], ecSig, false); err != nil {
		t.Errorf("VerifySignature(ECDSA): %v", err)
	}
	if err := pki.VerifySignature(&ecKey.PublicKey, crypto.SHA256, digest[:], []byte("bad"), false); err == nil {
		t.Error("VerifySignature(ECDSA) accepted bad sig")
	}
	pkcsSig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := pki.VerifySignature(&rsaKey.PublicKey, crypto.SHA256, digest[:], pkcsSig, false); err != nil {
		t.Errorf("VerifySignature(RSA PKCS1v15): %v", err)
	}
	pssSig, err := rsa.SignPSS(rand.Reader, rsaKey, crypto.SHA256, digest[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pki.VerifySignature(&rsaKey.PublicKey, crypto.SHA256, digest[:], pssSig, true); err != nil {
		t.Errorf("VerifySignature(RSA PSS): %v", err)
	}
	if err := pki.VerifySignature("not-a-key", crypto.SHA256, digest[:], pssSig, false); err == nil {
		t.Error("VerifySignature accepted unknown key type")
	}
}

func TestDefaultFetchCRLandOCSP(t *testing.T) {
	want := []byte("response-bytes")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/missing":
			http.NotFound(w, r)
			return
		case "/ocsp":
			if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/ocsp-request" {
				http.Error(w, "bad ocsp request", http.StatusBadRequest)
				return
			}
		}
		_, _ = w.Write(want)
	}))
	defer srv.Close()

	got, err := pki.DefaultFetchCRL(t.Context(), srv.URL+"/ca.crl")
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("DefaultFetchCRL = %q, %v", got, err)
	}
	if _, err := pki.DefaultFetchCRL(t.Context(), srv.URL+"/missing"); err == nil {
		t.Error("DefaultFetchCRL accepted 404")
	}
	got, err = pki.DefaultFetchOCSP(t.Context(), srv.URL+"/ocsp", []byte("req"))
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("DefaultFetchOCSP = %q, %v", got, err)
	}
	if _, err := pki.DefaultFetchOCSP(t.Context(), srv.URL+"/missing", []byte("req")); err == nil {
		t.Error("DefaultFetchOCSP accepted 404")
	}
}
