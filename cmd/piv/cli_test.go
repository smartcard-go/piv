package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/biometric"
)

func TestJSONOutput(t *testing.T) {
	card := readers(t)
	card.SetCertificate(piv.SlotAuthentication, certificate(t, "alice"))
	card.SetCHUID(piv.CHUID{Expiry: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)})

	out, err := execute(t, "--json", "readers")
	if err != nil {
		t.Fatal(err)
	}
	var rs []readerJSON
	if err := json.Unmarshal([]byte(out), &rs); err != nil || len(rs) != 3 || rs[2].PIV != "1.0" || rs[0].Status != "no card" {
		t.Errorf("list --json = %+v, %v:\n%s", rs, err, out)
	}

	out, err = execute(t, "--json", "info")
	if err != nil {
		t.Fatal(err)
	}
	var in infoJSON
	if err := json.Unmarshal([]byte(out), &in); err != nil {
		t.Fatal(err)
	}
	if len(in.Certificates) != 1 || in.Certificates[0].Slot != "9A" || in.Certificates[0].Algorithm != "ECC P-256" ||
		in.CHUID == nil || in.CHUID.Expiry != "2030-01-01" || len(in.PINs) != 1 || *in.PINs[0].Retries != 3 {
		t.Errorf("info --json:\n%s", out)
	}

	out, err = execute(t, "--json", "access", "status")
	if err != nil {
		t.Fatal(err)
	}
	var a accessJSON
	if err := json.Unmarshal([]byte(out), &a); err != nil || a.PINs[0].Reference != "80" || !a.PINs[0].Primary || a.Fingers == nil {
		t.Errorf("access status --json:\n%s", out)
	}

	out, err = execute(t, "--json", "certificates", "export", "9a")
	if err != nil {
		t.Fatal(err)
	}
	var cj certificateJSON
	if err := json.Unmarshal([]byte(out), &cj); err != nil || cj.Subject == "" || !strings.HasPrefix(cj.PEM, "-----BEGIN CERTIFICATE") {
		t.Errorf("cert get --json:\n%s", out)
	}
}

func TestPickingAReader(t *testing.T) {
	readers(t)
	for _, r := range []string{"2", "reader 0", "READER"} {
		if _, err := execute(t, "--reader", r, "access", "status"); err != nil {
			t.Errorf("--reader %q: %v", r, err)
		}
	}
	for _, r := range []string{"e", "9", "nowhere"} { // in all three; out of range; in none
		if _, err := execute(t, "--reader", r, "access", "status"); exitCode(err) != exitUsage {
			t.Errorf("--reader %q: %v, exit %d", r, err, exitCode(err))
		}
	}
}

func TestExitCodes(t *testing.T) {
	card := readers(t)
	card.SetPIN("123456", 2)
	t.Setenv("PIV_PIN", "000000")
	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"access", "verify-pin"}, exitWrongSecret},
		{[]string{"access", "verify-pin"}, exitBlocked},
		{[]string{"--reader", "0", "access", "status"}, exitNoCard},
		{[]string{"--reader", "1", "access", "status"}, exitNoCard},
		{[]string{"certificates", "export", "9c"}, exitEmpty},
		{[]string{"certificates", "export", "nonsense"}, exitUsage},
		{[]string{"--no-such-flag", "list"}, exitUsage},
	} {
		_, err := execute(t, tc.args...)
		if got := exitCode(err); got != tc.want {
			t.Errorf("piv %s: %v, exit %d, want %d", strings.Join(tc.args, " "), err, got, tc.want)
		}
	}
	t.Setenv("PIV_ADMIN_KEY", strings.Repeat("ab", 16))
	if _, err := execute(t, "keys", "generate", "9d"); exitCode(err) != exitWrongSecret {
		t.Errorf("a wrong administration key: %v, exit %d", err, exitCode(err))
	}
}

// --trace writes each command and answer, and leaves out the PIN.
func TestTraceLeavesOutSecrets(t *testing.T) {
	readers(t)
	t.Setenv("PIV_PIN", "123456")
	out, err := execute(t, "--trace", "access", "verify-pin")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "> 00 A4 04 00 A0000003080000100") || !strings.Contains(out, "> 00 20 00 80 (8 bytes, secret)") ||
		!strings.Contains(out, "< 9000 (success)") {
		t.Errorf("the trace:\n%s", out)
	}
	if strings.Contains(out, "313233343536") {
		t.Errorf("the PIN is in the trace:\n%s", out)
	}
}

func TestBinaryOutputDoesNotGoToATerminal(t *testing.T) {
	card := readers(t)
	priv := ecKey(t)
	card.SetKey(piv.SlotCardAuthentication, priv)
	terminal := isTerminal
	t.Cleanup(func() { isTerminal = terminal })
	isTerminal = func(io.Writer) bool { return true }
	public := file(t, "public.pem", publicPEM(t, priv.Public()))
	_, err := execute(t, "keys", "sign", "--public", public, "9e", file(t, "data", []byte("x")))
	if exitCode(err) != exitUsage || !strings.Contains(err.Error(), "--out") {
		t.Errorf("sign to a terminal: %v", err)
	}
}

// TestExportDER is certificates export and keys export with --der: the
// certificate's and the public key's DER, as x509 reads them; PEM without
// it; and DER, binary, not to a terminal.
func TestExportDER(t *testing.T) {
	card := readers(t)
	cert := certificate(t, "alice")
	card.SetCertificate(piv.SlotAuthentication, cert)
	dir := t.TempDir()
	if _, err := execute(t, "certificates", "export", "9a", "--der", "--out", filepath.Join(dir, "9a.der")); err != nil {
		t.Fatal(err)
	}
	if der, err := os.ReadFile(filepath.Join(dir, "9a.der")); err != nil || !bytes.Equal(der, cert.Raw) {
		t.Errorf("certificates export --der: %v", err)
	}
	if out, err := execute(t, "certificates", "export", "9a"); err != nil || !strings.HasPrefix(out, "-----BEGIN CERTIFICATE-----") {
		t.Errorf("certificates export: %q, %v", out, err)
	}
	if _, err := execute(t, "keys", "export", "9a", "--der", "--out", filepath.Join(dir, "9a.pub.der")); err != nil {
		t.Fatal(err)
	}
	der, err := os.ReadFile(filepath.Join(dir, "9a.pub.der"))
	if err != nil {
		t.Fatal(err)
	}
	if public, err := x509.ParsePKIXPublicKey(der); err != nil || !cert.PublicKey.(*ecdsa.PublicKey).Equal(public) {
		t.Errorf("keys export --der: %v", err)
	}

	terminal := isTerminal
	t.Cleanup(func() { isTerminal = terminal })
	isTerminal = func(io.Writer) bool { return true }
	if _, err := execute(t, "certificates", "export", "9a", "--der"); exitCode(err) != exitUsage {
		t.Errorf("DER to a terminal: %v", err)
	}
}

func TestReplacingAKeyInUseAsks(t *testing.T) {
	card := readers(t)
	card.SetCertificate(piv.SlotSignature, certificate(t, "in use"))
	managementKey(t)
	ask := askConfirm
	t.Cleanup(func() { askConfirm = ask })

	askConfirm = func(*cli.Command, string) bool { return false }
	if _, err := execute(t, "keys", "generate", "9c"); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Errorf("no answer: %v", err)
	}
	if card.Key(piv.SlotSignature) != nil {
		t.Error("the key was replaced")
	}
	asked := ""
	askConfirm = func(_ *cli.Command, q string) bool { asked = q; return true }
	if _, err := execute(t, "keys", "generate", "9c"); err != nil || !strings.Contains(asked, "CN=in use") {
		t.Errorf("a yes: %v, asked %q", err, asked)
	}
	askConfirm = func(*cli.Command, string) bool { t.Error("asked despite --force"); return false }
	if _, err := execute(t, "keys", "generate", "--force", "9c"); err != nil {
		t.Errorf("--force: %v", err)
	}
}

func TestCertRequestAndSelfSign(t *testing.T) {
	card := readers(t)
	priv := ecKey(t)
	card.SetKey(piv.SlotSignature, priv)
	t.Setenv("PIV_PIN", "123456")
	managementKey(t)
	public := file(t, "public.pem", publicPEM(t, priv.Public()))

	out, err := execute(t, "certificates", "request", "--public", public, "--subject", `CN=A\, Person,O=Agency,C=US`, "9c")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(out))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		t.Fatalf("request wrote %q", out)
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := csr.CheckSignature(); err != nil || csr.Subject.String() != `CN=A\, Person,O=Agency,C=US` {
		t.Errorf("the request: %v, %s", err, csr.Subject)
	}

	if out, err := execute(t, "certificates", "selfsign", "--public", public, "--subject", "CN=me", "--days", "30", "9c"); err != nil || !strings.Contains(out, "CN=me") {
		t.Fatalf("selfsign = %q, %v", out, err)
	}
	c, err := piv.Select(t.Context(), card)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := c.Certificate(t.Context(), piv.SlotSignature)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		t.Errorf("the self-signed certificate: %v", err)
	}
	if !cert.PublicKey.(*ecdsa.PublicKey).Equal(priv.Public()) {
		t.Error("the certificate is not for the slot's key")
	}
	// 9D's key does not sign, SP 800-73-5 §3.2.4.
	card.SetKey(piv.SlotKeyManagement, priv)
	if _, err := execute(t, "certificates", "request", "--public", public, "--subject", "CN=x", "9d"); err == nil {
		t.Error("9D signed a request")
	}
}

func TestParseName(t *testing.T) {
	for _, s := range []string{"CN=x", `CN=a\,b,OU=c,O=d,C=SE`, "SERIALNUMBER=7,L=Here,ST=There"} {
		n, err := parseName(s)
		if err != nil || n.String() != s {
			t.Errorf("%q: %q, %v", s, n.String(), err)
		}
	}
	// pkix.Name.String writes UID and DC as object identifiers, so check them
	// as parsed: in the order of the DER, the reverse of RFC 4514's.
	n, err := parseName("UID=jdoe,DC=example,DC=com")
	if err != nil || len(n.ExtraNames) != 3 || n.ExtraNames[0].Value != "com" || n.ExtraNames[2].Value != "jdoe" {
		t.Errorf("UID and DC: %+v, %v", n.ExtraNames, err)
	}
	for _, s := range []string{"", "CN", "XX=y", "CN=x,"} {
		if _, err := parseName(s); exitCode(err) != exitUsage {
			t.Errorf("%q: %v", s, err)
		}
	}
}

// contentSigner is a CA and a content signing certificate it issued.
func newContentSigner(t *testing.T) (ca *x509.Certificate, cert *x509.Certificate, key crypto.Signer) {
	t.Helper()
	ca, caKey := authority(t)
	k := ecKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(11),
		Subject:            pkix.Name{CommonName: "content signer"},
		NotBefore:          time.Now().Add(-time.Hour),
		NotAfter:           time.Now().Add(time.Hour),
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{piv.OIDContentSigning},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, k.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return ca, cert, k
}

func TestBio(t *testing.T) {
	card := readers(t)
	ca, signer, key := newContentSigner(t)
	ch := piv.CHUID{FASCN: make([]byte, 25), Expiry: time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)}
	ch, err := ch.Signed(signer, key, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	card.SetCHUID(ch)
	data, err := (&biometric.Facial{Images: []biometric.FacialImage{{ImageType: 1, DataType: biometric.ImageJPEG2000, Width: 420, Height: 560, Image: []byte("jp2 bytes")}}}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	r := &biometric.Record{Header: biometric.Header{FormatOwner: biometric.OwnerINCITS, FormatType: biometric.FormatFacial, Type: biometric.TypeFacial, Creator: "Agency"}, Data: data}
	if err := piv.SignBiometric(r, ch, signer, key, crypto.SHA256); err != nil {
		t.Fatal(err)
	}
	raw, err := r.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	card.Set(piv.FacialImage{Record: raw})
	t.Setenv("PIV_PIN", "123456")

	out, err := execute(t, "biometrics", "show", "face")
	if err != nil || !says(out, "record face: INCITS 385 facial images (001B:0501), signed") || !says(out, "face 1: JPEG 2000, 420×560") {
		t.Errorf("show = %q, %v", out, err)
	}
	path := t.TempDir() + "/face.jp2"
	if _, err := execute(t, "biometrics", "export", "--out", path, "face"); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "jp2 bytes" {
		t.Errorf("export wrote %q, %v", b, err)
	}
	roots := file(t, "roots.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))
	out, err = execute(t, "check", "signatures", "--roots", roots)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"face signed by CN=content signer", "fingerprints none", "iris none"} {
		if !says(out, want) {
			t.Errorf("verify does not say %q:\n%s", want, out)
		}
	}
}

// TestHelpAfterArguments is a command's --help after its arguments: its help,
// not an argument taken for a help topic.
func TestHelpAfterArguments(t *testing.T) {
	for _, args := range [][]string{
		{"biometrics", "export", "face", "--help"},
		{"keys", "sign", "9c", "file", "--help"},
		{"biometrics", "export", "--help"},
	} {
		out, err := execute(t, args...)
		if err != nil || !strings.Contains(out, "Usage:") || !strings.Contains(out, args[0]+" "+args[1]) {
			t.Errorf("%v: %v\n%s", args, err, out)
		}
	}
	if _, err := execute(t, "help", "nosuch"); err == nil {
		t.Error("piv help nosuch found a topic")
	}
}
