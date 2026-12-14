package cli_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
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
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/smartcard-go/iso7816/tlv"
	j2k "github.com/smartcard-go/jpeg2000"
	"github.com/smartcard-go/pcsc/pcsctest"
	"golang.org/x/crypto/ocsp"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/biometric"
	"github.com/smartcard-go/piv/cmd/piv/internal/clierr"
	"github.com/smartcard-go/piv/pivtest"
)

func TestAccessCommands(t *testing.T) {
	card := readers(t)
	a, buf := answerApp(t, "123456")
	out, err := executeApp(t, a, buf, "access", "verify-pin", "--reader", "Reader 0")
	if err != nil || out != "application PIN verified\n" || !card.Verified(piv.ApplicationPIN) {
		t.Fatalf("verify-pin = %q, %v", out, err)
	}

	// Change PIN asks twice and rejects mismatched entries.
	a, buf = answerApp(t, "123456", "24681357", "24681358")
	if _, err := executeApp(t, a, buf, "access", "change-pin", "--reader", "Reader 0"); err == nil || !strings.Contains(err.Error(), "differ") {
		t.Errorf("mismatched new PIN: %v", err)
	}
	a, buf = answerApp(t, "123456", "24681357", "24681357")
	if out, err := executeApp(t, a, buf, "access", "change-pin", "--reader", "Reader 0"); err != nil || out != "application PIN changed\n" {
		t.Fatalf("change-pin = %q, %v", out, err)
	}

	// Unblock PIN with PUK.
	card.SetPIN("24681357", 1)
	t.Setenv("PIV_PIN", "000000")
	_, _ = execute(t, "access", "verify-pin", "--reader", "Reader 0")
	if _, err := execute(t, "access", "verify-pin", "--reader", "Reader 0"); err == nil || !strings.Contains(err.Error(), "piv access unblock-pin") {
		t.Errorf("blocked PIN error = %v", err)
	}
	t.Setenv("PIV_PUK", "12345678")
	t.Setenv("PIV_NEW_PIN", "987654")
	if out, err := execute(t, "access", "unblock-pin", "--reader", "Reader 0"); err != nil || out != "application PIN set and unblocked\n" {
		t.Fatalf("unblock-pin = %q, %v", out, err)
	}

	// Change PUK.
	t.Setenv("PIV_NEW_PUK", "87654321")
	if out, err := execute(t, "access", "change-puk", "--reader", "Reader 0"); err != nil || out != "PUK changed\n" {
		t.Fatalf("change-puk = %q, %v", out, err)
	}

	// Global PIN selection.
	card.SetGlobalPIN("112233", 5, true)
	out, err = execute(t, "access", "status", "--reader", "Reader 0")
	if err != nil || !says(out, "global PIN 5 tries left asked for first") {
		t.Errorf("status = %q, %v", out, err)
	}
	t.Setenv("PIV_PIN", "112233")
	if _, err := execute(t, "access", "verify-pin", "--reader", "Reader 0"); err != nil || !card.Verified(piv.GlobalPIN) {
		t.Errorf("primary Global PIN: %v", err)
	}
	if _, err := execute(t, "access", "verify-pin", "--global", "--application", "--reader", "Reader 0"); clierr.ExitCode(err) != clierr.ExitUsage {
		t.Errorf("both --global and --application: %v", err)
	}

	// OCC finger verification.
	minutiae := bytes.Repeat([]byte{0x12, 0x34, 0x56}, 20)
	card.SetFinger(piv.PrimaryFingerOCC, minutiae, 5, 12, 60)
	if out, err := execute(t, "-r", "Reader 0", "access", "verify-finger", file(t, "finger.bin", minutiae)); err != nil || !says(out, "primary finger OCC verified") {
		t.Errorf("verify-finger = %q, %v", out, err)
	}

	// Admin key check.
	managementKey(t)
	if out, err := execute(t, "access", "check-admin-key", "-r", "Reader 0"); err != nil || !strings.Contains(out, "proved") {
		t.Errorf("check-admin-key = %q, %v", out, err)
	}
	if out, err := execute(t, "access", "check-admin-key", "--one-way", "-r", "Reader 0"); err != nil || !strings.Contains(out, "not authenticated") {
		t.Errorf("check-admin-key --one-way = %q, %v", out, err)
	}

	// No terminal names the environment variable.
	card.GenerateKey(piv.SlotAuthentication, piv.ECCP256)
	t.Setenv("PIV_PIN", "")
	_ = os.Unsetenv("PIV_PIN")
	a, buf = newTestApp()
	a.Session.AskSecret = func(string) ([]byte, error) { return nil, clierr.ErrNoTerminal }
	if _, err := executeApp(t, a, buf, "-r", "Reader 0", "access", "verify-pin"); err == nil || clierr.Reason(err) != "global PIN: no terminal to ask on; set PIV_PIN" {
		t.Errorf("no terminal = %v", err)
	}
}

func TestKeyGenerateAndSign(t *testing.T) {
	card := readers(t)
	managementKey(t)
	t.Setenv("PIV_PIN", "123456")

	// Generate with --selfsign and --compress.
	if _, err := execute(t, "keys", "generate", "9c", "--selfsign", "--subject", "CN=Me", "--compress"); err != nil {
		t.Fatal(err)
	}
	c, err := piv.Select(t.Context(), card)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := c.StoredCertificate(t.Context(), piv.SlotSignature)
	if err != nil || !stored.Compressed {
		t.Fatalf("StoredCertificate = %+v, %v", stored, err)
	}
	if _, err := execute(t, "keys", "generate", "9d", "--selfsign", "--subject", "CN=Me"); clierr.ExitCode(err) != clierr.ExitUsage {
		t.Errorf("--selfsign on 9D: %v", err)
	}
	if _, err := execute(t, "keys", "generate", "9c", "--force", "--selfsign", "--subject", "--compress"); clierr.ExitCode(err) != clierr.ExitUsage ||
		clierr.Reason(err) != `--subject needs a NAME, such as "CN=A. Person", not "--compress"` {
		t.Errorf("--subject --compress: %v", err)
	}

	// Sign and verify (ECDSA).
	data := file(t, "data", []byte("signed"))
	sig := filepath.Join(t.TempDir(), "sig")
	if _, err := execute(t, "keys", "sign", "--out", sig, "9c", data); err != nil {
		t.Fatal(err)
	}
	if out, err := execute(t, "keys", "verify", "9c", data, sig); err != nil || !strings.Contains(out, "holds") {
		t.Errorf("verify = %q, %v", out, err)
	}
	if _, err := execute(t, "keys", "verify", "9c", file(t, "other", []byte("nope")), sig); clierr.ExitCode(err) != clierr.ExitNotVerified {
		t.Errorf("wrong file verify: %v", err)
	}

	// Sign with RSA-PSS + --public.
	privRSA := rsaKey()
	card.SetKey(piv.SlotCardAuthentication, privRSA)
	pssSigPath := filepath.Join(t.TempDir(), "pss.sig")
	pubFile := file(t, "rsa.pub", publicPEM(t, privRSA.Public()))
	if _, err := execute(t, "keys", "sign", "--hash", "sha512", "--pss", "--public", pubFile, "--out", pssSigPath, "9e", data); err != nil {
		t.Fatal(err)
	}
	pssSig, err := os.ReadFile(pssSigPath)
	if err != nil {
		t.Fatal(err)
	}
	d512 := sha512.Sum512([]byte("signed"))
	if err := rsa.VerifyPSS(&privRSA.PublicKey, crypto.SHA512, d512[:], pssSig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}); err != nil {
		t.Errorf("VerifyPSS: %v", err)
	}
}

func TestKeyEncryptDecryptAndECDH(t *testing.T) {
	card := readers(t)
	t.Setenv("PIV_PIN", "123456")

	// Encrypt and decrypt (RSA OAEP).
	privRSA := rsaKey()
	card.SetKey(piv.SlotKeyManagement, privRSA)
	card.SetCertificate(piv.SlotKeyManagement, issued(t, privRSA.Public(), nil, nil))
	encPath := filepath.Join(t.TempDir(), "enc")
	if _, err := execute(t, "keys", "encrypt", "--oaep", "--out", encPath, "9d", file(t, "plain", []byte("secret msg"))); err != nil {
		t.Fatal(err)
	}
	if out, err := execute(t, "keys", "decrypt", "--oaep", "9d", encPath); err != nil || out != "secret msg" {
		t.Errorf("decrypt = %q, %v", out, err)
	}

	// ECDH on retired slot.
	privEC := ecKey(t)
	retired, _ := piv.RetiredSlot(3)
	card.SetKey(retired, privEC)
	peer, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	out, err := execute(t, "keys", "ecdh", "--public", file(t, "own.pem", publicPEM(t, privEC.Public())), "84", file(t, "peer.pem", publicPEM(t, peer.PublicKey())))
	if err != nil {
		t.Fatal(err)
	}
	own, _ := privEC.PublicKey.ECDH()
	wantZ, _ := peer.ECDH(own)
	if out != hex.EncodeToString(wantZ)+"\n" {
		t.Errorf("ecdh = %q, want %x", out, wantZ)
	}
}

func TestCertificatesAndObjects(t *testing.T) {
	card := readers(t)
	managementKey(t)
	t.Setenv("PIV_PIN", "123456")

	// Import, export (PEM & DER), delete.
	cert := certificate(t, "bob")
	certPath := file(t, "bob.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	if out, err := execute(t, "certificates", "import", "--compress", "9c", certPath); err != nil || !strings.Contains(out, "CN=bob") {
		t.Fatalf("import = %q, %v", out, err)
	}
	derPath := filepath.Join(t.TempDir(), "9c.der")
	if _, err := execute(t, "certificates", "export", "9c", "--der", "--out", derPath); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(derPath); err != nil || !bytes.Equal(b, cert.Raw) {
		t.Errorf("DER mismatch: %v", err)
	}
	if _, err := execute(t, "certificates", "delete", "--force", "9c"); err != nil {
		t.Fatal(err)
	}

	// CSR and selfsign.
	priv := ecKey(t)
	card.SetKey(piv.SlotSignature, priv)
	pubPath := file(t, "pub.pem", publicPEM(t, priv.Public()))
	csrOut, err := execute(t, "certificates", "request", "--public", pubPath, "--subject", `CN=A\, Person,O=Agency,C=US`, "9c")
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode([]byte(csrOut))
	if blk == nil || blk.Type != "CERTIFICATE REQUEST" {
		t.Fatalf("CSR output = %q", csrOut)
	}
	if csr, err := x509.ParseCertificateRequest(blk.Bytes); err != nil || csr.CheckSignature() != nil {
		t.Errorf("CSR verify: %v", err)
	}
	if out, err := execute(t, "certificates", "selfsign", "--public", pubPath, "--subject", "CN=me", "--days", "30", "9c"); err != nil || !strings.Contains(out, "CN=me") {
		t.Fatalf("selfsign = %q, %v", out, err)
	}

	// Objects show, nonconforming object, and single GET DATA for certificate object.
	card.SetObject(piv.ObjectPrintedInformation, tlv.Append(nil, 0x01, []byte("A. Person")))
	out, err := execute(t, "objects", "show", "printed-information")
	if err != nil || !says(out, "name A. Person") || !strings.Contains(out, "Conformance error, SP 800-73-5 part 1:") {
		t.Errorf("nonconforming show:\n%s\nerr=%v", out, err)
	}

	card2 := pivtest.NewCard()
	card2.SetCertificate(piv.SlotAuthentication, certificate(t, "alice"))
	reads := 0
	svc := pcsctest.Use(t)
	svc.AddReader("Reader 0", &pcsctest.Card{ATR: "\x3B\xFD", Respond: func(cmd []byte) ([]byte, error) {
		if len(cmd) > 4 && cmd[1] == piv.INSGetData {
			reads++
		}
		return card2.Respond(cmd)
	}})
	if out, err := execute(t, "-r", "Reader 0", "objects", "show", "5fc105"); err != nil || !says(out, "subject CN=alice") || reads != 1 {
		t.Errorf("objects show 5fc105: reads=%d err=%v\n%s", reads, err, out)
	}
}

func TestBiometricsAndCheckSignatures(t *testing.T) {
	card := readers(t)
	t.Setenv("PIV_PIN", "123456")
	ca, signer, key := newContentSigner(t)
	roots := rootsFile(t, ca)

	chuid, err := piv.CHUID{
		FASCN:    bytes.Repeat([]byte{0xD4}, 25),
		CardUUID: uuid.UUID{0x6f, 0x61, 0xf8, 0x07, 0xd9, 0x87, 0x46, 0xd5, 0xbc, 0x0f, 0x13, 0xda, 0x1f, 0x8c, 0x79, 0x28},
		Expiry:   time.Date(2031, 12, 31, 0, 0, 0, 0, time.UTC),
	}.Signed(signer, key, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	card.Set(chuid)

	img := image.NewRGBA(image.Rect(0, 0, 16, 16))
	for y := range 16 {
		for x := range 16 {
			img.Set(x, y, color.RGBA{R: uint8(x * 12), G: uint8(y * 12), B: uint8(x ^ y), A: 0xFF})
		}
	}
	var jp2 bytes.Buffer
	if err := j2k.Encode(&jp2, img, nil); err != nil {
		t.Fatal(err)
	}
	faceData, err := (&biometric.Facial{Images: []biometric.FacialImage{{
		ImageType: 1, DataType: biometric.ImageJPEG2000, Width: 16, Height: 16, ColorSpace: 1, SourceType: 2, Image: jp2.Bytes(),
	}}}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	faceRec := &biometric.Record{
		Header: biometric.Header{FormatOwner: biometric.OwnerINCITS, FormatType: biometric.FormatFacial, Type: biometric.TypeFacial, Creator: "Agency"},
		Data:   faceData,
	}
	if err := piv.SignBiometric(faceRec, chuid, signer, key, crypto.SHA256); err != nil {
		t.Fatal(err)
	}
	faceRaw, err := faceRec.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	card.Set(piv.FacialImage{Record: faceRaw})

	c, err := piv.Select(t.Context(), card)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte("123456"))
	chuidVal, _ := c.Object(t.Context(), piv.ObjectCHUID)
	faceVal, _ := c.Object(t.Context(), piv.ObjectFacialImage)
	so, err := piv.NewSecurityObject(map[tlv.Tag][]byte{piv.ObjectCHUID: chuidVal, piv.ObjectFacialImage: faceVal}, signer, key, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	card.Set(*so)

	if out, err := execute(t, "biometrics", "show", "face"); err != nil || !says(out, "face 1: JPEG 2000, 16×16") {
		t.Errorf("biometrics show = %q, %v", out, err)
	}
	pngPath := filepath.Join(t.TempDir(), "face.png")
	if _, err := execute(t, "biometrics", "export", "--png", "--out", pngPath, "face"); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(pngPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if decoded, err := png.Decode(f); err != nil || decoded.Bounds() != img.Bounds() {
		t.Errorf("decoded PNG = %v, %v", decoded, err)
	}

	out, err := execute(t, "check", "signatures", "--roots", roots)
	if err != nil || !says(out, "CHUID signed by CN=content signer") || !says(out, "hashes match") || !says(out, "face signed by CN=content signer") {
		t.Errorf("check signatures = %v\n%s", err, out)
	}
}

func TestCheckCardRevocationAndSM(t *testing.T) {
	card := readers(t)
	caKey := ecKey(t)
	crlCA := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CRL CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	crlCADER, _ := x509.CreateCertificate(rand.Reader, crlCA, crlCA, caKey.Public(), caKey)
	crlCACert, _ := x509.ParseCertificate(crlCADER)
	cakKey := ecKey(t)
	cakTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(77), Subject: pkix.Name{CommonName: "card"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{piv.OIDCardAuth},
		CRLDistributionPoints: []string{"http://crl.example/ca.crl"},
		OCSPServer:            []string{"http://ocsp.example/"},
	}
	cakDER, _ := x509.CreateCertificate(rand.Reader, cakTmpl, crlCACert, cakKey.Public(), caKey)
	cakCert, _ := x509.ParseCertificate(cakDER)
	card.SetKey(piv.SlotCardAuthentication, cakKey)
	card.SetCertificate(piv.SlotCardAuthentication, cakCert)

	revokedCRL, _ := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: time.Now().Add(-time.Hour), NextUpdate: time.Now().Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: cakCert.SerialNumber, RevocationTime: time.Now()}},
	}, crlCACert, caKey)
	a, buf := newTestApp()
	a.FetchCRL = func(_ context.Context, _ string) ([]byte, error) { return revokedCRL, nil }
	if _, err := executeApp(t, a, buf, "check", "card", "-r", "Reader 0", "--cak", "--roots", rootsFile(t, crlCACert), "--fetch-crls"); !errors.Is(err, clierr.ErrRevoked) {
		t.Errorf("revoked CAK = %v, want ErrRevoked", err)
	}
	goodOCSP, _ := ocsp.CreateResponse(crlCACert, crlCACert, ocsp.Response{
		Status: ocsp.Good, SerialNumber: cakCert.SerialNumber,
		ThisUpdate: time.Now().Add(-time.Hour), NextUpdate: time.Now().Add(time.Hour),
	}, caKey)
	a.FetchOCSP = func(_ context.Context, _ string, _ []byte) ([]byte, error) { return goodOCSP, nil }
	if out, err := executeApp(t, a, buf, "check", "card", "-r", "Reader 0", "--cak", "--roots", rootsFile(t, crlCACert), "--ocsp"); err != nil || !says(out, "1 OCSP responses") {
		t.Errorf("good OCSP CAK = %v\n%s", err, out)
	}

	// A 9E certificate without id-PIV-cardAuth EKU must be rejected.
	noEKUTmpl := *cakTmpl
	noEKUTmpl.SerialNumber = big.NewInt(78)
	noEKUTmpl.UnknownExtKeyUsage = nil
	noEKUDER, _ := x509.CreateCertificate(rand.Reader, &noEKUTmpl, crlCACert, cakKey.Public(), caKey)
	noEKUCert, _ := x509.ParseCertificate(noEKUDER)
	card.SetCertificate(piv.SlotCardAuthentication, noEKUCert)
	if _, err := executeApp(t, a, buf, "check", "card", "-r", "Reader 0", "--cak", "--roots", rootsFile(t, crlCACert)); !errors.Is(err, piv.ErrCardNotAuthenticated) {
		t.Errorf("CAK without OIDCardAuth = %v, want ErrCardNotAuthenticated", err)
	}
	card.SetCertificate(piv.SlotCardAuthentication, cakCert)

	smRoot := card.SetUpSecureMessaging(piv.CipherSuite2, true)
	if out, err := execute(t, "check", "card", "-r", "Reader 0", "--sm", "--roots", rootsFile(t, smRoot)); err != nil || !says(out, "SM-AUTH:") {
		t.Errorf("check card --sm = %v\n%s", err, out)
	}

	var jb bytes.Buffer
	_ = jpeg.Encode(&jb, image.NewGray(image.Rect(0, 0, 8, 8)), nil)
	_ = sha256.Sum256(jb.Bytes())
}

func TestVCIAndNFCWarnings(t *testing.T) {
	const yubiKeyNFC = "\x3B\x8D\x80\x01\x80\x73\xC0\x21\xC0\x57\x59\x75\x62\x69\x4B\x65\x79\xF9"

	// Contactless VCI with pairing code.
	card := readers(t)
	card.SetUpSecureMessaging(piv.CipherSuite2, false)
	card.SetPairingCode("12345678", true)
	card.SetContactless(true)
	a, buf := answerApp(t, "123456")
	if _, err := executeApp(t, a, buf, "-r", "Reader 0", "access", "verify-pin"); err == nil {
		t.Error("PIN verified contactless in clear")
	}
	a, buf = answerApp(t, "12345678", "123456")
	// Without --sm-roots or --insecure-sm, --pair must refuse to connect.
	if _, err := executeApp(t, a, buf, "-r", "Reader 0", "--pair", "access", "verify-pin"); err == nil {
		t.Fatal("--pair succeeded without --sm-roots or --insecure-sm")
	}
	a, buf = answerApp(t, "12345678", "123456")
	if _, err := executeApp(t, a, buf, "-r", "Reader 0", "--pair", "--insecure-sm", "access", "verify-pin"); err != nil || !card.Verified(piv.ApplicationPIN) {
		t.Fatalf("PIN over VCI: %v", err)
	}

	// NFC warning printed once before prompt, never under --secure --sm-roots.
	svc := pcsctest.Use(t)
	nfcCard := pivtest.NewCard()
	smCA := nfcCard.SetUpSecureMessaging(piv.CipherSuite2, false)
	smRootsPath := filepath.Join(t.TempDir(), "sm-roots.pem")
	if err := os.WriteFile(smRootsPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: smCA.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	svc.AddReader("NFC", &pcsctest.Card{ATR: yubiKeyNFC, Respond: nfcCard.Respond})

	a, buf = newTestApp()
	warnedFirst := false
	a.Session.AskSecret = func(string) ([]byte, error) {
		warnedFirst = a.Session.Cleartext.Warned()
		return []byte("123456"), nil
	}
	out, err := executeApp(t, a, buf, "-r", "NFC", "access", "verify-pin")
	if err != nil || !warnedFirst || strings.Count(out, "warning:") != 1 {
		t.Errorf("NFC warning before prompt: warnedFirst=%v err=%v\n%s", warnedFirst, err, out)
	}
	t.Setenv("PIV_PIN", "123456")
	if out, err := execute(t, "-r", "NFC", "--secure", "--sm-roots", smRootsPath, "access", "verify-pin"); err != nil || strings.Contains(out, "warning:") {
		t.Errorf("NFC under --secure --sm-roots: %v\n%s", err, out)
	}
}
