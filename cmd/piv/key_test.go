package main

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv"
)

var rsaKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

func ecKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// file writes b to a file of its own and returns its path.
func file(t *testing.T, name string, b []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func publicPEM(t *testing.T, public crypto.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func TestKeySignWithTheCertificatesKey(t *testing.T) {
	card := readers(t)
	priv := ecKey(t)
	card.SetKey(piv.SlotSignature, priv)
	card.SetCertificate(piv.SlotSignature, issued(t, priv.Public(), nil, nil))
	answer(t, "123456")
	data := file(t, "data", []byte("sign me"))
	sig, err := execute(t, "keys", "sign", "--reader", "Reader 0", "9c", data)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("sign me"))
	if !ecdsa.VerifyASN1(&priv.PublicKey, digest[:], []byte(sig)) {
		t.Error("the signature does not verify")
	}
}

func TestKeySignWithPSSAndAPublicKeyFile(t *testing.T) {
	card := readers(t)
	priv := rsaKey()
	card.SetKey(piv.SlotCardAuthentication, priv)
	out := filepath.Join(t.TempDir(), "sig")
	data := file(t, "data", []byte("sign me"))
	public := file(t, "public.pem", publicPEM(t, priv.Public()))
	if _, err := execute(t, "keys", "sign", "--reader", "Reader 0", "--hash", "sha512", "--pss", "--public", public, "--out", out, "9e", data); err != nil {
		t.Fatal(err)
	}
	sig, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha512.Sum512([]byte("sign me"))
	if err := rsa.VerifyPSS(&priv.PublicKey, crypto.SHA512, digest[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}); err != nil {
		t.Error(err)
	}
}

func TestKeySignOfASlotWithoutAPublicKeySaysSo(t *testing.T) {
	card := readers(t)
	card.SetKey(piv.SlotSignature, ecKey(t))
	data := file(t, "data", []byte("m"))
	_, err := execute(t, "keys", "sign", "--reader", "Reader 0", "9c", data)
	if err == nil || !strings.Contains(err.Error(), "--public") {
		t.Errorf("err = %v", err)
	}
}

func TestKeySignWithAWrongPIN(t *testing.T) {
	card := readers(t)
	priv := ecKey(t)
	card.SetKey(piv.SlotSignature, priv)
	t.Setenv("PIV_PIN", "000000")
	public := file(t, "public.pem", publicPEM(t, priv.Public()))
	data := file(t, "data", []byte("m"))
	_, err := execute(t, "keys", "sign", "--reader", "Reader 0", "--public", public, "9c", data)
	if err == nil || err.Error() != "wrong application PIN (80): 2 tries left" {
		t.Errorf("err = %v", err)
	}
}

func TestKeyDecrypt(t *testing.T) {
	card := readers(t)
	priv := rsaKey()
	card.SetKey(piv.SlotKeyManagement, priv)
	card.SetCertificate(piv.SlotKeyManagement, issued(t, priv.Public(), nil, nil))
	t.Setenv("PIV_PIN", "123456")
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &priv.PublicKey, []byte("plain"), nil)
	if err != nil {
		t.Fatal(err)
	}
	out, err := execute(t, "keys", "decrypt", "--reader", "Reader 0", "--oaep", "9d", file(t, "ct", ct))
	if err != nil || out != "plain" {
		t.Errorf("decrypt = %q, %v", out, err)
	}
}

func TestKeyAgree(t *testing.T) {
	card := readers(t)
	priv := ecKey(t)
	retired, _ := piv.RetiredSlot(3)
	card.SetKey(retired, priv)
	t.Setenv("PIV_PIN", "123456")
	peer, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	out, err := execute(t, "keys", "agree", "--reader", "Reader 0", "--public", file(t, "own.pem", publicPEM(t, priv.Public())),
		"84", file(t, "peer.pem", publicPEM(t, peer.PublicKey())))
	if err != nil {
		t.Fatal(err)
	}
	own, err := priv.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	z, err := peer.ECDH(own)
	if err != nil {
		t.Fatal(err)
	}
	if out != hex.EncodeToString(z)+"\n" {
		t.Errorf("agree = %q, want %x", out, z)
	}
}

func TestCardAuthenticate(t *testing.T) {
	card := readers(t)
	ca, caKey := authority(t)
	priv := ecKey(t)
	card.SetKey(piv.SlotCardAuthentication, priv)
	card.SetCertificate(piv.SlotCardAuthentication, issued(t, priv.Public(), ca, caKey))
	answer(t) // PKI-CAK asks for no PIN
	roots := file(t, "roots.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))
	out, err := execute(t, "check", "card", "--reader", "Reader 0", "--cak", "--roots", roots)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out, "PKI-CAK: the card holds the key of CN=cardholder") {
		t.Errorf("out = %q", out)
	}
	other, _ := authority(t)
	if _, err := execute(t, "check", "card", "--reader", "Reader 0", "--cak", "--roots",
		file(t, "other.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: other.Raw}))); err == nil {
		t.Error("a card outside the roots was authenticated")
	}
}

// SYM-CAK: the key read in hex, its algorithm from its length, no
// certificate or --roots; another key is a card not authenticated, and a
// card without the key says so.
func TestCardAuthenticateSymmetric(t *testing.T) {
	card := readers(t)
	key := bytes.Repeat([]byte{0x42}, 24)
	card.SetSymmetricCardAuthenticationKey(piv.TripleDES, key)

	t.Setenv("PIV_CARD_AUTH_KEY", hex.EncodeToString(key))
	out, err := execute(t, "check", "card", "-r", "Reader 0", "--sym")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out, "SYM-CAK: the card holds the symmetric card authentication key (3DES)") {
		t.Errorf("out = %q", out)
	}

	t.Setenv("PIV_CARD_AUTH_KEY", hex.EncodeToString(bytes.Repeat([]byte{0x24}, 24)))
	_, err = execute(t, "check", "card", "-r", "Reader 0", "--sym", "--sym-algorithm", "3des")
	if !errors.Is(err, piv.ErrCardNotAuthenticated) || exitCode(err) != exitNotVerified {
		t.Errorf("another key: %v", err)
	}

	t.Setenv("PIV_CARD_AUTH_KEY", hex.EncodeToString(bytes.Repeat([]byte{0x42}, 16)))
	if _, err = execute(t, "check", "card", "-r", "Reader 0", "--sym"); err == nil || !strings.Contains(reason(err), "no symmetric card authentication key") {
		t.Errorf("an AES-128 key the card does not have: %v", err)
	}
	if _, err = execute(t, "check", "card", "-r", "Reader 0", "--sym", "--cak"); exitCode(err) != exitUsage {
		t.Errorf("--sym with --cak: %v", err)
	}
	if _, err = execute(t, "check", "card", "-r", "Reader 0"); exitCode(err) != exitUsage || !strings.Contains(reason(err), "--roots") {
		t.Errorf("PKI-AUTH without --roots: %v", err)
	}
}

// issued is a certificate for public, issued by ca with caKey, or
// self-signed by a new key where ca is nil.
func issued(t *testing.T, public crypto.PublicKey, ca *x509.Certificate, caKey crypto.Signer) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "cardholder"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	parent := tmpl
	if ca != nil {
		parent = ca
	} else {
		caKey = ecKey(t)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, public, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func authority(t *testing.T) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key := ecKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "PIV CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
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

func TestCardVerify(t *testing.T) {
	card := readers(t)
	ca, caKey := authority(t)
	key := ecKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(9),
		Subject:            pkix.Name{CommonName: "content signer"},
		NotBefore:          time.Now().Add(-time.Hour),
		NotAfter:           time.Now().Add(time.Hour),
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{piv.OIDContentSigning},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	ch := piv.CHUID{Expiry: time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)}
	ch, err = ch.Signed(signer, key, crypto.SHA256)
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
	t.Setenv("PIV_PIN", "123456")
	roots := file(t, "roots.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))
	out, err := execute(t, "check", "signatures", "--reader", "Reader 0", "--roots", roots)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"CHUID signed by CN=content signer", "hashes match chuid"} {
		if !says(out, want) {
			t.Errorf("verify does not say %q:\n%s", want, out)
		}
	}
}

// TestASlotIsItsKeyReference is a SLOT given by name, which the command does
// not take: it answers with the key reference to give.
func TestASlotIsItsKeyReference(t *testing.T) {
	readers(t)
	for name, want := range map[string]string{"authentication": "9a", "card-authentication": "9e", "retired-3": "84"} {
		_, err := execute(t, "certificates", "export", "-r", "Reader 0", name)
		if exitCode(err) != exitUsage || reason(err) != "give "+name+" as its key reference, "+want {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := execute(t, "certificates", "export", "-r", "Reader 0", "9A"); exitCode(err) == exitUsage {
		t.Errorf("9A in capitals: %v", err)
	}
}

// encrypt is decrypt's counterpart: to the slot's certificate's key, or
// --public's, with no card where --public is given; and only to RSA keys of
// the slots that decrypt.
func TestKeyEncrypt(t *testing.T) {
	card := readers(t)
	priv := rsaKey()
	card.SetKey(piv.SlotKeyManagement, priv)
	card.SetCertificate(piv.SlotKeyManagement, issued(t, priv.Public(), nil, nil))
	t.Setenv("PIV_PIN", "123456")
	plain := file(t, "plain", []byte("a session key"))
	for _, oaep := range [][]string{nil, {"--oaep"}} {
		ct := filepath.Join(t.TempDir(), "ct")
		if _, err := execute(t, append([]string{"keys", "encrypt", "-r", "Reader 0", "9d", plain, "--out", ct}, oaep...)...); err != nil {
			t.Fatal(err)
		}
		out, err := execute(t, append([]string{"keys", "decrypt", "-r", "Reader 0", "9d", ct}, oaep...)...)
		if err != nil || out != "a session key" {
			t.Errorf("%v: decrypt = %q, %v", oaep, out, err)
		}
	}
	der, err := x509.MarshalPKIXPublicKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	public := file(t, "9d.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	if _, err := execute(t, "keys", "encrypt", "-r", "Nowhere", "9d", plain, "--public", public, "--out", filepath.Join(t.TempDir(), "ct")); err != nil {
		t.Errorf("--public, with no card: %v", err)
	}
	if _, err := execute(t, "keys", "encrypt", "-r", "Reader 0", "9a", plain, "--public", public); exitCode(err) != exitUsage {
		t.Errorf("to 9a: %v", err)
	}
	ec := ecKey(t)
	card.SetCertificate(piv.SlotKeyManagement, issued(t, ec.Public(), nil, nil))
	if _, err := execute(t, "keys", "encrypt", "-r", "Reader 0", "9d", plain); exitCode(err) != exitUsage || !strings.Contains(reason(err), "keys agree") {
		t.Errorf("to an ECC key: %v", err)
	}
}
