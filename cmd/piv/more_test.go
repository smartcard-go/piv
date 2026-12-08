package main

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"image"
	"image/jpeg"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/smartcard-go/iso7816/tlv"
	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/biometric"
)

// Every command people run has examples in its help.
func TestEveryCommandHasExamples(t *testing.T) {
	var walk func(c *cli.Command, path []string)
	walk = func(c *cli.Command, path []string) {
		if len(c.Commands) == 0 && len(path) > 0 && path[0] != "help" && path[0] != "completion" {
			if _, ok := examples[strings.Join(path, " ")]; !ok {
				t.Errorf("piv %s has no examples", strings.Join(path, " "))
			}
		}
		for _, sub := range c.Commands {
			walk(sub, append(path, sub.Name))
		}
	}
	walk(newApp(), nil)
}

func TestKeyPublicAndVerify(t *testing.T) {
	card := readers(t)
	priv := ecKey(t)
	card.SetKey(piv.SlotSignature, priv)
	card.SetCertificate(piv.SlotSignature, issued(t, priv.Public(), nil, nil))
	out, err := execute(t, "key", "public", "9c")
	if err != nil || !strings.Contains(out, "PUBLIC KEY") {
		t.Fatalf("public = %q, %v", out, err)
	}
	t.Setenv("PIV_PIN", "123456")
	data := file(t, "data", []byte("signed"))
	sig := t.TempDir() + "/sig"
	if _, err := execute(t, "key", "sign", "--out", sig, "9c", data); err != nil {
		t.Fatal(err)
	}
	if out, err := execute(t, "key", "verify", "9c", data, sig); err != nil || !strings.Contains(out, "holds") {
		t.Errorf("verify = %q, %v", out, err)
	}
	other := file(t, "other", []byte("not signed"))
	if _, err := execute(t, "key", "verify", "9c", other, sig); exitCode(err) != exitNotVerified {
		t.Errorf("another file: %v, exit %d", err, exitCode(err))
	}
}

func TestKeyGenerateSelfSign(t *testing.T) {
	card := readers(t)
	managementKey(t)
	t.Setenv("PIV_PIN", "123456")
	if _, err := execute(t, "key", "generate", "9a", "--selfsign", "CN=Me"); err != nil {
		t.Fatal(err)
	}
	c, err := piv.Select(t.Context(), card)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := c.Certificate(t.Context(), piv.SlotAuthentication)
	if err != nil || cert.Subject.CommonName != "Me" {
		t.Fatalf("Certificate = %v, %v", cert, err)
	}
	if _, err := execute(t, "key", "generate", "9d", "--selfsign", "CN=Me"); exitCode(err) != exitUsage {
		t.Errorf("--selfsign on 9D: %v", err)
	}
}

func TestPINForget(t *testing.T) {
	card := readers(t)
	t.Setenv("PIV_PIN", "123456")
	if _, err := execute(t, "pin", "verify"); err != nil {
		t.Fatal(err)
	}
	if out, err := execute(t, "pin", "forget"); err != nil || !strings.Contains(out, "forgotten") {
		t.Fatalf("forget = %q, %v", out, err)
	}
	if card.Verified(piv.ApplicationPIN) {
		t.Error("the card still holds the PIN verified")
	}
}

func TestAdminAuthenticate(t *testing.T) {
	readers(t)
	managementKey(t)
	if out, err := execute(t, "admin", "authenticate"); err != nil || !strings.Contains(out, "proved") {
		t.Errorf("mutual = %q, %v", out, err)
	}
	if out, err := execute(t, "admin", "authenticate", "--one-way"); err != nil || !strings.Contains(out, "not authenticated") {
		t.Errorf("one-way = %q, %v", out, err)
	}
	t.Setenv("PIV_MANAGEMENT_KEY", strings.Repeat("ab", 16))
	if _, err := execute(t, "admin", "authenticate"); exitCode(err) != exitWrongSecret {
		t.Errorf("a wrong key: %v", err)
	}
}

func TestObjectEdit(t *testing.T) {
	card := readers(t)
	card.Set(piv.KeyHistory{OnCardCerts: 1})
	managementKey(t)
	edit := editFile
	t.Cleanup(func() { editFile = edit })
	editFile = func(_ *cli.Command, path string) error {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(path, bytes.Replace(b, []byte(`"OnCardCerts": 1`), []byte(`"OnCardCerts": 2`), 1), 0o600)
	}
	if out, err := execute(t, "object", "edit", "key-history"); err != nil || !strings.Contains(out, "written") {
		t.Fatalf("edit = %q, %v", out, err)
	}
	c, err := piv.Select(t.Context(), card)
	if err != nil {
		t.Fatal(err)
	}
	if kh, err := c.Get[piv.KeyHistory](t.Context()); err != nil || kh.OnCardCerts != 2 {
		t.Errorf("Key History = %+v, %v", kh, err)
	}
	// What breaks part 1 is not written.
	editFile = func(_ *cli.Command, path string) error {
		return os.WriteFile(path, []byte(`{"OnCardCerts": 0, "OffCardCerts": 1}`), 0o600)
	}
	if _, err := execute(t, "object", "edit", "key-history"); exitCode(err) != exitUsage {
		t.Errorf("an edit that breaks footnote 25: %v", err)
	}
	editFile = func(*cli.Command, string) error { return nil }
	if out, err := execute(t, "object", "edit", "key-history"); err != nil || !strings.Contains(out, "no change") {
		t.Errorf("no edit = %q, %v", out, err)
	}
}

// signerFiles writes a content signer's certificate and key as PEM files.
func signerFiles(t *testing.T, cert *x509.Certificate, key crypto.Signer) (certPath, keyPath string) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return file(t, "signer.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})),
		file(t, "signer.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func jpegImage(t *testing.T, w, h int) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := jpeg.Encode(&b, image.NewGray(image.Rect(0, 0, w, h)), nil); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// jpeg2000 is the start of a JPEG 2000 codestream of w by h: SOC, then SIZ.
func jpeg2000(w, h uint32) []byte {
	b := []byte{0xFF, 0x4F, 0xFF, 0x51, 0x00, 0x29, 0x00, 0x00}
	b = binary.BigEndian.AppendUint32(b, w)
	b = binary.BigEndian.AppendUint32(b, h)
	return append(b, make([]byte, 40)...)
}

func TestIssue(t *testing.T) {
	card := readers(t)
	managementKey(t)
	t.Setenv("PIV_PIN", "123456")
	ca, signer, key := newContentSigner(t)
	certPath, keyPath := signerFiles(t, signer, key)
	sign := []string{"--signer-cert", certPath, "--signer-key", keyPath}
	roots := file(t, "roots.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))

	out, err := execute(t, append([]string{"issue", "chuid", "--expiry", "2031-12-31", "--fascn", strings.Repeat("D4", 25)}, sign...)...)
	if err != nil || !strings.Contains(out, "signed by CN=content signer") {
		t.Fatalf("issue chuid = %q, %v", out, err)
	}
	if _, err := execute(t, append([]string{"issue", "chuid", "--expiry", "2031-12-31"}, sign...)...); exitCode(err) != exitUsage {
		t.Errorf("replacing the CHUID did not ask: %v", err)
	}

	for _, tc := range []struct {
		modality string
		file     []byte
	}{
		{"face", jpegImage(t, 24, 32)},
		{"iris", jpeg2000(320, 240)},
		{"fingerprints", minutiaeRecord(t)},
	} {
		path := file(t, tc.modality, tc.file)
		if out, err := execute(t, append([]string{"issue", "bio", tc.modality, path}, sign...)...); err != nil || !strings.Contains(out, "signed by") {
			t.Fatalf("issue bio %s = %q, %v", tc.modality, out, err)
		}
	}
	out, err = execute(t, "bio", "verify", "--roots", roots)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"fingerprints signed by", "face signed by", "iris signed by"} {
		if !says(out, want) {
			t.Errorf("bio verify does not say %q:\n%s", want, out)
		}
	}
	if out, err := execute(t, "--json", "bio", "show", "face"); err != nil || !strings.Contains(out, `"width": 24`) {
		t.Errorf("bio show face = %q, %v", out, err)
	}

	card.Set(piv.PrintedInformation{Name: "A. Person", Expiry: time.Date(2031, 12, 31, 0, 0, 0, 0, time.UTC)})
	if out, err := execute(t, append([]string{"issue", "security-object"}, sign...)...); err != nil || !strings.Contains(out, "printed-information") {
		t.Fatalf("issue security-object = %q, %v", out, err)
	}
	out, err = execute(t, "card", "verify", "--roots", roots)
	if err != nil || !says(out, "hashes match") || !strings.Contains(out, "facial-image") {
		t.Errorf("card verify = %q, %v", out, err)
	}
}

func minutiaeRecord(t *testing.T) []byte {
	t.Helper()
	b, err := (&biometric.Minutiae{
		ProductOwner: 1, ProductType: 1, Width: 400, Height: 500, ResolutionX: 197, ResolutionY: 197,
		Views: []biometric.FingerView{{Position: 2, Quality: 80, Minutiae: []biometric.Minutia{{Type: biometric.MinutiaRidgeEnding, X: 10, Y: 20}}}},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestShowingANonconformingObject(t *testing.T) {
	card := readers(t)
	card.SetObject(piv.ObjectPrintedInformation, tlv.Append(nil, 0x01, []byte("A. Person")))
	t.Setenv("PIV_PIN", "123456")
	out, err := execute(t, "object", "show", "printed-information")
	if err != nil {
		t.Fatal(err)
	}
	if !says(out, "name A. Person") || !strings.Contains(out, "note: object 5FC109 is not as SP 800-73-5 part 1 has it: the employee affiliation (02) is missing") {
		t.Errorf("show:\n%s", out)
	}
}
