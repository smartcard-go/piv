package cli_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/pcsc/pcsctest"
	"github.com/spf13/cobra"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/cmd/piv/internal/cli"
	"github.com/smartcard-go/piv/cmd/piv/internal/clierr"
	"github.com/smartcard-go/piv/cmd/piv/internal/render"
	"github.com/smartcard-go/piv/pivtest"
)

func TestMain(m *testing.M) {
	if tmp, err := os.MkdirTemp("", "piv-cli-test-*"); err == nil {
		defer func() { _ = os.RemoveAll(tmp) }()
		_ = os.Setenv("HOME", tmp)
		_ = os.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "config"))
	}
	for _, name := range []string{
		"PIV_CONFIG", "PIV_READER", "PIV_PIN", "PIV_NEW_PIN", "PIV_PUK", "PIV_NEW_PUK",
		"PIV_ADMIN_KEY", "PIV_MANAGEMENT_KEY", "PIV_CARD_AUTH_KEY",
		"PIV_PAIRING_CODE", "PIV_SECURE", "PIV_EXTENDED", "PIV_SM_ROOTS",
		"PIV_JSON", "PIV_VERBOSE", "PIV_TRACE", "PIV_PAIR",
	} {
		_ = os.Unsetenv(name)
	}
	m.Run()
}

func newTestApp() (*cli.App, *bytes.Buffer) {
	var out bytes.Buffer
	a := cli.New()
	a.In = bytes.NewReader(nil)
	a.Out = &out
	a.Err = &out
	a.Session.IsTerminal = func(io.Writer) bool { return false }
	return a, &out
}

func executeApp(t *testing.T, a *cli.App, out *bytes.Buffer, args ...string) (string, error) {
	t.Helper()
	out.Reset()
	err := a.Execute(t.Context(), args)
	return out.String(), err
}

func execute(t *testing.T, args ...string) (string, error) {
	t.Helper()
	a, out := newTestApp()
	return executeApp(t, a, out, args...)
}

func answerApp(t *testing.T, answers ...string) (*cli.App, *bytes.Buffer) {
	t.Helper()
	a, out := newTestApp()
	a.Session.AskSecret = func(prompt string) ([]byte, error) {
		if len(answers) == 0 {
			t.Errorf("asked %q with no answer left", prompt)
			return nil, errors.New("no answer")
		}
		ans := answers[0]
		answers = answers[1:]
		return []byte(ans), nil
	}
	return a, out
}

func says(out, want string) bool {
	return strings.Contains(strings.Join(strings.Fields(out), " "), strings.Join(strings.Fields(want), " "))
}

func readers(t *testing.T) *pivtest.Card {
	t.Helper()
	svc := pcsctest.Use(t)
	card := pivtest.NewCard()
	svc.AddReader("Empty", nil)
	svc.AddReader("Other card", &pcsctest.Card{ATR: "\x3B\x00", Respond: func([]byte) ([]byte, error) { return []byte{0x6A, 0x82}, nil }})
	svc.AddReader("Reader 0", &pcsctest.Card{ATR: "\x3B\xFD", Respond: card.Respond})
	return card
}

func file(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func managementKey(t *testing.T) {
	t.Helper()
	t.Setenv("PIV_ADMIN_KEY", hex.EncodeToString(pivtest.DefaultAdministrationKey))
}

func ecKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

var rsaKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

func publicPEM(t *testing.T, public crypto.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func certificateExpiry() time.Time {
	return time.Now().UTC().Truncate(24*time.Hour).AddDate(2, 0, 0)
}

func certificate(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	key := ecKey(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    certificateExpiry().AddDate(-3, 0, 0),
		NotAfter:     certificateExpiry(),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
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
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return ca, key
}

func issued(t *testing.T, pub crypto.PublicKey, ca *x509.Certificate, caKey crypto.Signer) *x509.Certificate {
	t.Helper()
	if ca == nil {
		ca, caKey = authority(t)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "cardholder"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, pub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func newContentSigner(t *testing.T) (ca, cert *x509.Certificate, key crypto.Signer) {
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

func rootsFile(t *testing.T, root *x509.Certificate) string {
	t.Helper()
	return file(t, "roots.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}))
}

func TestReadersAndInfo(t *testing.T) {
	card := readers(t)
	out, err := execute(t, "readers")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"# READER CARD", "0 Empty no card", "1 Other card no PIV application", "2 Reader 0 PIV card"} {
		if !says(out, want) {
			t.Errorf("readers does not say %q:\n%s", want, out)
		}
	}

	card.SetCertificate(piv.SlotAuthentication, certificate(t, "alice"))
	card.SetCHUID(piv.CHUID{
		CardUUID: uuid.MustParse("3f2504e0-4f89-41d3-9a0c-0305e82c3301"),
		Expiry:   time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
	})
	out, err = execute(t, "info")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Card UUID 3f2504e0-4f89-41d3-9a0c-0305e82c3301",
		"CHUID expires 2030-01-01; not signed",
		"application PIN 3 tries left",
		"9A PIV authentication ECC P-256 " + certificateExpiry().Format(time.DateOnly) + " CN=alice",
		"9C digital signature - - no certificate",
	} {
		if !says(out, want) {
			t.Errorf("info does not say %q:\n%s", want, out)
		}
	}
	if says(out, "PIV AID") {
		t.Errorf("info shows AID without --verbose:\n%s", out)
	}
	out, err = execute(t, "--verbose", "info")
	if err != nil || !says(out, "PIV AID A000000308000010000100 (application version 1.0)") {
		t.Errorf("info --verbose: %v\n%s", err, out)
	}
}

func TestJSONOutput(t *testing.T) {
	card := readers(t)
	card.SetCertificate(piv.SlotAuthentication, certificate(t, "alice"))
	card.SetCHUID(piv.CHUID{Expiry: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)})

	out, err := execute(t, "--json", "readers")
	if err != nil {
		t.Fatal(err)
	}
	var rs []render.ReaderJSON
	if err := json.Unmarshal([]byte(out), &rs); err != nil || len(rs) != 3 || rs[2].PIV != "1.0" || rs[0].Status != "no card" {
		t.Errorf("readers --json = %+v, %v:\n%s", rs, err, out)
	}

	out, err = execute(t, "--json", "info")
	if err != nil {
		t.Fatal(err)
	}
	var in render.InfoJSON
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
	var acc render.AccessJSON
	if err := json.Unmarshal([]byte(out), &acc); err != nil || acc.PINs[0].Reference != "80" || !acc.PINs[0].Primary || acc.Fingers == nil {
		t.Errorf("access status --json:\n%s", out)
	}

	out, err = execute(t, "--json", "certificates", "export", "9a")
	if err != nil {
		t.Fatal(err)
	}
	var cj render.CertificateJSON
	if err := json.Unmarshal([]byte(out), &cj); err != nil || cj.Subject == "" || !strings.HasPrefix(cj.PEM, "-----BEGIN CERTIFICATE") {
		t.Errorf("certificates export --json:\n%s", out)
	}
}

func TestPickingReadersAndMultipleCards(t *testing.T) {
	readers(t)
	for _, r := range []string{"2", "reader 0", "READER"} {
		if _, err := execute(t, "--reader", r, "access", "status"); err != nil {
			t.Errorf("--reader %q: %v", r, err)
		}
	}
	for _, r := range []string{"e", "9", "nowhere"} {
		if _, err := execute(t, "--reader", r, "access", "status"); clierr.ExitCode(err) != clierr.ExitUsage {
			t.Errorf("--reader %q: %v, exit %d", r, err, clierr.ExitCode(err))
		}
	}

	svc := pcsctest.Use(t)
	for _, name := range []pcsc.Reader{"Reader A", "Reader B"} {
		svc.AddReader(name, &pcsctest.Card{ATR: "\x3B\xFD", Respond: pivtest.NewCard().Respond})
	}
	_, err := execute(t, "info")
	if clierr.ExitCode(err) != clierr.ExitUsage || !strings.Contains(clierr.Reason(err), "2 readers hold a PIV card") {
		t.Errorf("two PIV cards: %v", err)
	}
	if _, err := execute(t, "--reader", "1", "info"); err != nil {
		t.Errorf("--reader 1: %v", err)
	}

	pcsctest.Use(t)
	out, err := execute(t, "readers")
	if err != nil || out != "no readers attached\n" {
		t.Errorf("no readers = %q, %v", out, err)
	}
}

func TestExitCodesAndTrace(t *testing.T) {
	card := readers(t)
	card.SetPIN("123456", 2)
	t.Setenv("PIV_PIN", "000000")
	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"access", "verify-pin"}, clierr.ExitWrongSecret},
		{[]string{"access", "verify-pin"}, clierr.ExitBlocked},
		{[]string{"--reader", "0", "access", "status"}, clierr.ExitNoCard},
		{[]string{"--reader", "1", "access", "status"}, clierr.ExitNoCard},
		{[]string{"certificates", "export", "9c"}, clierr.ExitEmpty},
		{[]string{"certificates", "export", "nonsense"}, clierr.ExitUsage},
		{[]string{"--no-such-flag", "list"}, clierr.ExitUsage},
	} {
		_, err := execute(t, tc.args...)
		if got := clierr.ExitCode(err); got != tc.want {
			t.Errorf("piv %s: %v, exit %d, want %d", strings.Join(tc.args, " "), err, got, tc.want)
		}
	}
	t.Setenv("PIV_ADMIN_KEY", strings.Repeat("ab", 16))
	if _, err := execute(t, "keys", "generate", "9d"); clierr.ExitCode(err) != clierr.ExitWrongSecret {
		t.Errorf("wrong admin key: %v, exit %d", err, clierr.ExitCode(err))
	}

	readers(t)
	t.Setenv("PIV_PIN", "123456")
	out, err := execute(t, "--trace", "access", "verify-pin")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "> 00 A4 04 00 A0000003080000100") ||
		!strings.Contains(out, "> 00 20 00 80 (8 bytes, secret)") ||
		!strings.Contains(out, "< 9000 (success)") ||
		strings.Contains(out, "313233343536") {
		t.Errorf("trace output:\n%s", out)
	}
}

func TestEveryCommandHasExamplesAndHelpAfterArgs(t *testing.T) {
	a, _ := newTestApp()
	root := a.NewRootCmd()
	var walk func(c *cobra.Command, path []string)
	walk = func(c *cobra.Command, path []string) {
		if len(c.Commands()) == 0 && len(path) > 0 && path[0] != "help" && path[0] != "completion" {
			if c.Example == "" {
				t.Errorf("piv %s has no examples", strings.Join(path, " "))
			}
		}
		for _, sub := range c.Commands() {
			walk(sub, append(path, sub.Name()))
		}
	}
	walk(root, nil)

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
}

type completionCase struct {
	args      []string
	want, not []string
}

func assertCompletions(t *testing.T, cases []completionCase) {
	t.Helper()
	for _, tc := range cases {
		out, err := execute(t, tc.args...)
		if err != nil {
			t.Fatalf("%v: %v", tc.args, err)
		}
		for _, w := range tc.want {
			if !strings.Contains(out, w) {
				t.Errorf("%v: no %q in\n%s", tc.args, w, out)
			}
		}
		for _, n := range tc.not {
			if strings.Contains(out, n) {
				t.Errorf("%v: %q in\n%s", tc.args, n, out)
			}
		}
	}
}

func TestCobraShellCompletion(t *testing.T) {
	readers(t)
	assertCompletions(t, []completionCase{
		{[]string{"__complete", "certificates", ""}, []string{"export\t", "selfsign\t"}, nil},
		{[]string{"__complete", "certificates", "export", ""}, []string{"9a\tPIV authentication", "95\tretired key management 20"}, []string{"card-authentication"}},
		{[]string{"__complete", "keys", "sign", ""}, []string{"9c\tdigital signature"}, []string{"9d\t", "82\t"}},
		{[]string{"__complete", "keys", "decrypt", ""}, []string{"9d\tkey management", "82\tretired key management 1"}, []string{"9a\t"}},
		{[]string{"__complete", "keys", "generate", ""}, []string{"9d\t"}, []string{"82\t"}},
		{[]string{"__complete", "objects", "show", ""}, []string{
			"chuid\tCard Holder Unique Identifier (5FC102)",
			"capability\tCard Capability Container (5FC107)",
			"discovery\tDiscovery Object (7E)",
			"biometric-group\tBiometric Information Templates Group Template (7F61)",
			"sm-signer\tSecure Messaging Certificate Signer (5FC122)",
			"pairing-code\tPairing Code Reference Data Container (5FC123, PIN)",
		}, nil},
		{[]string{"__complete", "biometrics", "export", ""}, []string{"face\tCardholder Facial Image (5FC108)"}, nil},
		{[]string{"__complete", "certificates", "export", "9a", ""}, nil, []string{"9a\t"}},
		{[]string{"__complete", "--reader", ""}, []string{"Reader 0\treader 2"}, nil},
		{[]string{"__complete", "access", "status", "-r", ""}, []string{"Other card\treader 1"}, nil},
		{[]string{"__complete", "keys", "generate", "--algorithm", ""}, []string{"eccp384\tECC P-384"}, nil},
		{[]string{"__complete", "keys", "sign", "--hash", ""}, []string{"sha3-256\tSHA3-256"}, nil},
		{[]string{"__complete", "certificates", "import", "--admin-algorithm", ""}, []string{"aes192\tAES-192"}, nil},
		// NoArgs commands disable filename completion (:4).
		{[]string{"__complete", "readers", ""}, []string{":4"}, nil},
		{[]string{"__complete", "info", ""}, []string{":4"}, nil},
		{[]string{"__complete", "access", "status", ""}, []string{":4"}, nil},
		{[]string{"__complete", "access", "verify-pin", ""}, []string{":4"}, nil},
		{[]string{"__complete", "access", "change-pin", ""}, []string{":4"}, nil},
		{[]string{"__complete", "access", "change-puk", ""}, []string{":4"}, nil},
		{[]string{"__complete", "access", "unblock-pin", ""}, []string{":4"}, nil},
		{[]string{"__complete", "access", "check-admin-key", ""}, []string{":4"}, nil},
		{[]string{"__complete", "objects", "list", ""}, []string{":4"}, nil},
		{[]string{"__complete", "check", "card", ""}, []string{":4"}, nil},
		{[]string{"__complete", "check", "signatures", ""}, []string{":4"}, nil},
		{[]string{"__complete", "config", "show", ""}, []string{":4"}, nil},
		// access verify-finger positional + --finger flag completions.
		{[]string{"__complete", "access", "verify-finger", ""}, []string{":0"}, nil},
		{[]string{"__complete", "access", "verify-finger", "minutiae.bin", ""}, []string{":4"}, nil},
		{[]string{"__complete", "access", "verify-finger", "--finger", ""}, []string{"primary\tprimary finger OCC", "secondary\tsecondary finger OCC", ":36"}, nil},
	})
}

func TestCobraFlagShellCompletion(t *testing.T) {
	assertCompletions(t, []completionCase{
		// File flags advertise expected extensions (:8).
		{[]string{"__complete", "--config", ""}, []string{"yaml", "yml", "toml", "json", ":8"}, nil},
		{[]string{"__complete", "--sm-roots", ""}, []string{"pem", "crt", "cer", ":8"}, nil},
		{[]string{"__complete", "info", "--roots", ""}, []string{"pem", "crt", "cer", ":8"}, nil},
		{[]string{"__complete", "check", "card", "--roots", ""}, []string{"pem", "crt", "cer", ":8"}, nil},
		{[]string{"__complete", "check", "card", "--intermediates", ""}, []string{"pem", "crt", "cer", ":8"}, nil},
		{[]string{"__complete", "check", "card", "--crl", ""}, []string{"crl", "pem", "der", ":8"}, nil},
		{[]string{"__complete", "check", "signatures", "--roots", ""}, []string{"pem", "crt", "cer", ":8"}, nil},
		{[]string{"__complete", "check", "signatures", "--intermediates", ""}, []string{"pem", "crt", "cer", ":8"}, nil},
		{[]string{"__complete", "check", "signatures", "--crl", ""}, []string{"crl", "pem", "der", ":8"}, nil},
		{[]string{"__complete", "keys", "sign", "--public", ""}, []string{"pem", "pub", "crt", "cer", ":8"}, nil},
		{[]string{"__complete", "keys", "verify", "--public", ""}, []string{"pem", "pub", "crt", "cer", ":8"}, nil},
		{[]string{"__complete", "keys", "encrypt", "--public", ""}, []string{"pem", "pub", "crt", "cer", ":8"}, nil},
		{[]string{"__complete", "keys", "decrypt", "--public", ""}, []string{"pem", "pub", "crt", "cer", ":8"}, nil},
		{[]string{"__complete", "keys", "ecdh", "--public", ""}, []string{"pem", "pub", "crt", "cer", ":8"}, nil},
		{[]string{"__complete", "certificates", "request", "--public", ""}, []string{"pem", "pub", "crt", "cer", ":8"}, nil},
		{[]string{"__complete", "certificates", "selfsign", "--public", ""}, []string{"pem", "pub", "crt", "cer", ":8"}, nil},
		{[]string{"__complete", "objects", "import", "--from-json", ""}, []string{"json", ":8"}, nil},
		// --out keeps Cobra default file completion (:0).
		{[]string{"__complete", "keys", "export", "--out", ""}, []string{":0"}, nil},
		{[]string{"__complete", "keys", "sign", "--out", ""}, []string{":0"}, nil},
		{[]string{"__complete", "certificates", "export", "--out", ""}, []string{":0"}, nil},
		{[]string{"__complete", "objects", "export", "--out", ""}, []string{":0"}, nil},
		{[]string{"__complete", "biometrics", "export", "--out", ""}, []string{":0"}, nil},
		// Non-file string/int flags disable filename completion (:4).
		{[]string{"__complete", "keys", "generate", "--subject", ""}, []string{":4"}, nil},
		{[]string{"__complete", "keys", "generate", "--days", ""}, []string{":4"}, nil},
		{[]string{"__complete", "certificates", "request", "--subject", ""}, []string{":4"}, nil},
		{[]string{"__complete", "certificates", "selfsign", "--subject", ""}, []string{":4"}, nil},
		{[]string{"__complete", "certificates", "selfsign", "--days", ""}, []string{":4"}, nil},
		{[]string{"__complete", "biometrics", "export", "--index", ""}, []string{":4"}, nil},
	})
}

func TestMissingArgsShowsSubcommandHelp(t *testing.T) {
	for _, args := range [][]string{
		{"access", "verify-finger"},
		{"objects", "show"},
		{"objects", "export"},
		{"certificates", "show"},
		{"keys", "generate"},
		{"biometrics", "show"},
	} {
		var outBuf, errBuf bytes.Buffer
		a := cli.New()
		a.In = bytes.NewReader(nil)
		a.Out = &outBuf
		a.Err = &errBuf
		err := a.Execute(t.Context(), args)
		if clierr.ExitCode(err) != clierr.ExitUsage {
			t.Errorf("piv %v: exit = %d (%v), want ExitUsage", args, clierr.ExitCode(err), err)
		}
		if clierr.Reason(err) != "" {
			t.Errorf("piv %v: expected silent error reason after help shown, got %q", args, clierr.Reason(err))
		}
		if outBuf.Len() != 0 {
			t.Errorf("piv %v: expected stdout empty, got %q", args, outBuf.String())
		}
		if !strings.Contains(errBuf.String(), "Usage:") || !strings.Contains(errBuf.String(), strings.Join(args, " ")) {
			t.Errorf("piv %v: expected subcommand help on stderr, got:\n%s", args, errBuf.String())
		}
	}

	if _, err := execute(t, "access", "verify-finger", "a.bin", "b.bin"); clierr.ExitCode(err) != clierr.ExitUsage {
		t.Errorf("extra arg to verify-finger: %v (exit %d), want ExitUsage", err, clierr.ExitCode(err))
	}
}

func TestUpfrontValidationAndMissingObjects(t *testing.T) {
	for _, args := range [][]string{
		{"keys", "generate", "9a", "--selfsign", "--subject", "CN=Me", "--days", "0"},
		{"keys", "generate", "82"},
		{"keys", "sign", "9d"},
		{"keys", "decrypt", "9a"},
		{"keys", "ecdh", "9a"},
		{"keys", "verify", "9c"},
		{"biometrics", "export", "--png", "fingerprints"},
		{"certificates", "import", "9a"},
	} {
		if _, err := execute(t, args...); clierr.ExitCode(err) != clierr.ExitUsage {
			t.Errorf("piv %s: %v (exit %d), want ExitUsage", strings.Join(args, " "), err, clierr.ExitCode(err))
		}
	}

	readers(t)
	for name, want := range map[string]string{"authentication": "9a", "card-authentication": "9e", "retired-3": "84"} {
		_, err := execute(t, "certificates", "export", "-r", "Reader 0", name)
		if clierr.ExitCode(err) != clierr.ExitUsage || clierr.Reason(err) != "give "+name+" as its key reference, "+want {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := execute(t, "objects", "show", "-r", "Reader 0", "cert-9a"); clierr.ExitCode(err) != clierr.ExitUsage ||
		clierr.Reason(err) != "a slot's certificate is shown by piv certificates show 9a" {
		t.Errorf("cert-9a: %v", err)
	}

	t.Setenv("PIV_PIN", "123456")
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"objects", "export", "pairing-code"}, "the card holds no pairing-code (5FC123)"},
		{[]string{"objects", "show", "5fc109"}, "the card holds no printed-information (5FC109)"},
		{[]string{"biometrics", "show", "face"}, "the card holds no facial-image (5FC108)"},
		{[]string{"certificates", "export", "9d"}, "slot 9D (key management) holds no certificate"},
		{[]string{"keys", "export", "9d"}, "slot 9D (key management) holds no certificate, which is where its key's public key is kept"},
	} {
		_, err := execute(t, append([]string{"-r", "Reader 0"}, tc.args...)...)
		if err == nil || clierr.Reason(err) != tc.want || clierr.ExitCode(err) != clierr.ExitEmpty {
			t.Errorf("%v: %v, want %q", tc.args, err, tc.want)
		}
	}
}

func TestBinaryOutputTerminalAndConfirmReplace(t *testing.T) {
	card := readers(t)
	priv := ecKey(t)
	card.SetKey(piv.SlotCardAuthentication, priv)
	a, out := newTestApp()
	a.Session.IsTerminal = func(io.Writer) bool { return true }
	public := file(t, "public.pem", publicPEM(t, priv.Public()))
	if _, err := executeApp(t, a, out, "keys", "sign", "--public", public, "9e", file(t, "data", []byte("x"))); clierr.ExitCode(err) != clierr.ExitUsage || !strings.Contains(err.Error(), "--out") {
		t.Errorf("sign to terminal: %v", err)
	}

	card.SetCertificate(piv.SlotSignature, certificate(t, "in use"))
	managementKey(t)

	a, out = newTestApp()
	a.Session.AskConfirm = func(string) bool { return false }
	if _, err := executeApp(t, a, out, "keys", "generate", "9c"); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Errorf("declined confirm: %v", err)
	}
	if card.Key(piv.SlotSignature) != nil {
		t.Error("key was replaced after decline")
	}

	asked := ""
	a, out = newTestApp()
	a.Session.AskConfirm = func(q string) bool { asked = q; return true }
	if _, err := executeApp(t, a, out, "keys", "generate", "9c"); err != nil || !strings.Contains(asked, "CN=in use") {
		t.Errorf("confirmed: %v, asked %q", err, asked)
	}

	a, out = newTestApp()
	a.Session.AskConfirm = func(string) bool { t.Error("asked despite --force"); return false }
	if _, err := executeApp(t, a, out, "keys", "generate", "--force", "9c"); err != nil {
		t.Errorf("--force: %v", err)
	}
}
