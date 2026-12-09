package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/pcsc/pcsctest"
	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
)

// execute runs the command line with args against the PC/SC service the test
// put in place.
func execute(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	app := newApp()
	app.Writer, app.ErrWriter = &out, &out
	err := app.Run(t.Context(), append([]string{"piv"}, args...))
	return out.String(), err
}

func certificate(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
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

// certificateExpiry is when the tests' certificates expire: two years from
// today, at midnight, far enough off that nothing says how soon.
func certificateExpiry() time.Time {
	return time.Now().UTC().Truncate(24*time.Hour).AddDate(2, 0, 0)
}

// says reports whether out says want, however the columns are padded.
func says(out, want string) bool {
	return strings.Contains(strings.Join(strings.Fields(out), " "), strings.Join(strings.Fields(want), " "))
}

// TestMain unsets the variables the command reads: a PIN, administration key or
// reader exported in the shell running the tests is not the tests'. A test
// that wants one sets it with t.Setenv.
func TestMain(m *testing.M) {
	for _, name := range []string{"PIV_READER", "PIV_PIN", "PIV_NEW_PIN", "PIV_PUK", "PIV_NEW_PUK", "PIV_ADMIN_KEY", "PIV_MANAGEMENT_KEY", "PIV_CARD_AUTH_KEY", "PIV_PAIRING_CODE", "PIV_SECURE", "PIV_EXTENDED"} {
		_ = os.Unsetenv(name)
	}
	m.Run()
}

// readers puts a PIV card in "Reader 0", an empty reader, and a card that is
// not PIV, in front of the command.
func readers(t *testing.T) *pivtest.Card {
	t.Helper()
	svc := pcsctest.Use(t)
	card := pivtest.NewCard()
	svc.AddReader("Empty", nil)
	svc.AddReader("Other card", &pcsctest.Card{ATR: "\x3B\x00", Respond: func([]byte) ([]byte, error) { return []byte{0x6A, 0x82}, nil }})
	svc.AddReader("Reader 0", &pcsctest.Card{ATR: "\x3B\xFD", Respond: card.Respond})
	return card
}

func TestListShowsThePIVApplicationInEachReader(t *testing.T) {
	readers(t)
	out, err := execute(t, "readers")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"# READER CARD", "0 Empty no card", "1 Other card no PIV application", "2 Reader 0 PIV card"} {
		if !says(out, want) {
			t.Errorf("list does not say %q:\n%s", want, out)
		}
	}
}

func TestInfoFindsTheReaderWithAPIVApplication(t *testing.T) {
	card := readers(t)
	card.SetCertificate(piv.SlotAuthentication, certificate(t, "alice"))
	card.SetCHUID(piv.CHUID{
		CardUUID: uuid.MustParse("3f2504e0-4f89-41d3-9a0c-0305e82c3301"),
		Expiry:   time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
	})
	out, err := execute(t, "info")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Card UUID 3f2504e0-4f89-41d3-9a0c-0305e82c3301",
		"CHUID expires 2030-01-01; not signed",
		"application PIN 3 tries left",
		"SLOT PURPOSE KEY EXPIRES SUBJECT ---- ------------------- --------- ---------- --------------",
		"9A PIV authentication ECC P-256 " + certificateExpiry().Format(time.DateOnly) + " CN=alice",
		"9C digital signature - - no certificate",
	} {
		if !says(out, want) {
			t.Errorf("info does not say %q:\n%s", want, out)
		}
	}
	if says(out, "PIV AID") {
		t.Errorf("info says the AID, which every card has, without --verbose:\n%s", out)
	}
	out, err = execute(t, "--verbose", "info")
	if err != nil || !says(out, "PIV AID A000000308000010000100 (application version 1.0)") {
		t.Errorf("info --verbose: %v\n%s", err, out)
	}
}

func TestInfoOfANewCard(t *testing.T) {
	readers(t)
	out, err := execute(t, "--reader", "Reader 0", "info")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"CHUID none", "9A PIV authentication - - no certificate"} {
		if !says(out, want) {
			t.Errorf("info does not say %q:\n%s", want, out)
		}
	}
}

func TestCertWritesThePEM(t *testing.T) {
	card := readers(t)
	cert := certificate(t, "alice")
	card.SetCertificate(piv.SlotSignature, cert)
	out, err := execute(t, "certificates", "export", "9c")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(out))
	if block == nil || block.Type != "CERTIFICATE" || !bytes.Equal(block.Bytes, cert.Raw) {
		t.Errorf("cert wrote %q", out)
	}
}

func TestCertOfAnEmptySlot(t *testing.T) {
	readers(t)
	if _, err := execute(t, "certificates", "export", "9a"); err == nil || !strings.Contains(err.Error(), "holds no certificate") {
		t.Errorf("cert 9a = %v, want a slot holding no certificate", err)
	}
}

func TestCertRefusesWhatIsNotASlot(t *testing.T) {
	readers(t)
	if _, err := execute(t, "certificates", "export", "pin"); err == nil {
		t.Error("cert pin was accepted")
	}
}

func TestNoReaderWithAPIVApplication(t *testing.T) {
	svc := pcsctest.Use(t)
	svc.AddReader("Empty", nil)
	if _, err := execute(t, "info"); err == nil || !strings.Contains(err.Error(), "no reader holds a card with a PIV application") {
		t.Errorf("info = %v", err)
	}
}

func TestNoReaders(t *testing.T) {
	pcsctest.Use(t)
	out, err := execute(t, "readers")
	if err != nil || out != "no readers attached\n" {
		t.Errorf("list = %q, %v", out, err)
	}
}

// No flag is shared, between commands or between apps: urfave/cli keeps
// whether a flag was set in the flag, so a shared one would report a later
// run's flag set and pass over its environment variable.
func TestFlagsAreNotShared(t *testing.T) {
	seen := map[cli.Flag]string{}
	var walk func(app int, path string, cmd *cli.Command)
	walk = func(app int, path string, cmd *cli.Command) {
		for _, f := range cmd.Flags {
			at := fmt.Sprintf("app %d: %s --%s", app, path, f.Names()[0])
			if first, ok := seen[f]; ok {
				t.Errorf("%s is the flag of %s too", at, first)
			}
			seen[f] = at
		}
		for _, sub := range cmd.Commands {
			walk(app, path+" "+sub.Name, sub)
		}
	}
	walk(1, "piv", newApp())
	walk(2, "piv", newApp())
}

func TestNameWithoutCode(t *testing.T) {
	retired, _ := piv.RetiredSlot(3)
	for _, tc := range []struct {
		v    fmt.Stringer
		want string
	}{
		{piv.SlotAuthentication, "PIV authentication"},
		{retired, "retired key management 3"},
		{piv.ApplicationPIN, "application PIN"},
		{piv.PrimaryFingerOCC, "primary finger OCC"},
		{piv.Slot(0x05), "05"},
	} {
		if got := nameWithoutCode(tc.v); got != tc.want {
			t.Errorf("nameWithoutCode(%v) = %q, want %q", tc.v, got, tc.want)
		}
	}
}

// TestAMissingObjectIsSaidPlainly is an object, biometric or certificate the
// card does not hold: said in the command's words, by the name it was asked
// for by, with the exit code of an empty object.
func TestAMissingObjectIsSaidPlainly(t *testing.T) {
	readers(t)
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
		if err == nil || reason(err) != tc.want || exitCode(err) != exitEmpty {
			t.Errorf("%v: %v, want %q", tc.args, err, tc.want)
		}
	}
}

// TestTwoPIVCardsAreNotGuessedBetween is two readers with a PIV card and no
// --reader: the command asks which, naming both, rather than take the
// first.
func TestTwoPIVCardsAreNotGuessedBetween(t *testing.T) {
	svc := pcsctest.Use(t)
	for _, name := range []pcsc.Reader{"Reader A", "Reader B"} {
		svc.AddReader(name, &pcsctest.Card{ATR: "\x3B\xFD", Respond: pivtest.NewCard().Respond})
	}
	_, err := execute(t, "info")
	if exitCode(err) != exitUsage || reason(err) != "2 readers hold a PIV card; choose one with --reader, by its number or name:\n"+
		"  #  READER    CARD\n  -  --------  --------\n  0  Reader A  PIV card\n  1  Reader B  PIV card" {
		t.Errorf("info with two PIV cards: %v", err)
	}
	if _, err := execute(t, "--reader", "1", "info"); err != nil {
		t.Errorf("--reader 1: %v", err)
	}
}
