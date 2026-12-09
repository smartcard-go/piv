package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/smartcard-go/pcsc/pcsctest"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
)

func rootsFile(t *testing.T, root *x509.Certificate) string {
	t.Helper()
	return file(t, "roots.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}))
}

func TestTheVirtualContactInterfaceFromTheCommandLine(t *testing.T) {
	card := readers(t)
	card.SetUpSecureMessaging(piv.CipherSuite2, false)
	card.SetPairingCode("12345678", true)
	card.SetContactless(true)

	answer(t, "123456")
	if _, err := execute(t, "-r", "Reader 0", "access", "verify-pin"); err == nil {
		t.Error("the PIN was verified contactless, in the clear")
	}
	answer(t, "87654321")
	if out, err := execute(t, "-r", "Reader 0", "--pair", "access", "status"); err == nil || !strings.Contains(err.Error(), "pairing code is wrong") {
		t.Errorf("a wrong pairing code: %q, %v", out, err)
	}
	answer(t, "12345678", "123456")
	if out, err := execute(t, "-r", "Reader 0", "--pair", "access", "verify-pin"); err != nil {
		t.Fatalf("the PIN over the VCI: %q, %v", out, err)
	}
	if !card.Verified(piv.ApplicationPIN) {
		t.Error("the PIN is not verified")
	}
}

func TestSecureFlag(t *testing.T) {
	card := readers(t)
	card.SetUpSecureMessaging(piv.CipherSuite7, true)
	out, err := execute(t, "-r", "Reader 0", "--secure", "--trace", "objects", "show", "discovery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "# secure messaging with") || !strings.Contains(out, "0C CB 3F FF") && !strings.Contains(out, "0CCB3FFF") {
		t.Errorf("the trace does not show secure messaging:\n%s", out)
	}
	if !card.SecureMessaging() {
		t.Error("the card holds no session keys")
	}
}

func TestCardAuthenticateSM(t *testing.T) {
	card := readers(t)
	id := uuid.New()
	card.SetCHUID(piv.CHUID{CardUUID: id, Expiry: time.Now().AddDate(1, 0, 0)})
	root := card.SetUpSecureMessaging(piv.CipherSuite2, true)
	out, err := execute(t, "check", "card", "-r", "Reader 0", "--sm", "--roots", rootsFile(t, root))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"SM-AUTH: the card holds the secure messaging key its CVC vouches for",
		"card UUID " + id.String(),
		"role 00: the card's secure messaging key, CICC",
		"intermediate CVC",
		"role 12: an intermediate CVC",
	} {
		if !says(out, want) {
			t.Errorf("does not say %q:\n%s", want, out)
		}
	}
	other := pivtest.NewCard().SetUpSecureMessaging(piv.CipherSuite2, false)
	if _, err := execute(t, "check", "card", "-r", "Reader 0", "--sm", "--roots", rootsFile(t, other)); err == nil {
		t.Error("SM-AUTH under another root")
	}

	out, err = execute(t, "-r", "Reader 0", "objects", "show", "sm-signer")
	if err != nil {
		t.Fatal(err)
	}
	if !says(out, "checked verifies with the content signing certificate's key") {
		t.Errorf("the intermediate CVC is not broken down:\n%s", out)
	}
}

func TestOCCFromTheCommandLine(t *testing.T) {
	card := readers(t)
	minutiae := bytes.Repeat([]byte{0x12, 0x34, 0x56}, 20)
	card.SetFinger(piv.PrimaryFingerOCC, minutiae, 5, 12, 60)

	out, err := execute(t, "-r", "Reader 0", "access", "status")
	if err != nil {
		t.Fatal(err)
	}
	if !says(out, "primary finger OCC 5 tries left") || !says(out, "12 to 60 minutiae") {
		t.Errorf("status:\n%s", out)
	}
	wrong := file(t, "wrong.bin", bytes.Repeat([]byte{0x65, 0x43, 0x21}, 20))
	if _, err := execute(t, "-r", "Reader 0", "access", "verify-finger", wrong); err == nil || !strings.Contains(err.Error(), "4 tries left") {
		t.Errorf("another finger: %v", err)
	}
	out, err = execute(t, "-r", "Reader 0", "access", "verify-finger", file(t, "finger.bin", minutiae))
	if err != nil {
		t.Fatal(err)
	}
	if !says(out, "primary finger OCC (96) verified") {
		t.Errorf("verify: %q", out)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// yubiKeyNFC is a YubiKey's ATR on a contactless reader, as the reader makes
// it: 3B 8D 80 01, then the historical bytes, "YubiKey" among them.
const yubiKeyNFC = "\x3B\x8D\x80\x01\x80\x73\xC0\x21\xC0\x57\x59\x75\x62\x69\x4B\x65\x79\xF9"

// TestAPINOverNFCWarns is a PIN sent to a contactless card in the clear: a
// warning, once, before it goes; none where nothing secret goes, or where
// secure messaging protects it, or where the card is not contactless.
func TestAPINOverNFCWarns(t *testing.T) {
	const warning = "warning: the PIN goes to the card over NFC unencrypted"
	svc := pcsctest.Use(t)
	card := pivtest.NewCard()
	card.SetUpSecureMessaging(piv.CipherSuite2, false)
	svc.AddReader("NFC", &pcsctest.Card{ATR: yubiKeyNFC, Respond: card.Respond})
	t.Setenv("PIV_PIN", "123456")

	out, err := execute(t, "-r", "NFC", "access", "verify-pin")
	if err != nil || strings.Count(out, warning) != 1 {
		t.Errorf("verify-pin over NFC: %v\n%s", err, out)
	}
	if out, err := execute(t, "-r", "NFC", "info"); err != nil || strings.Contains(out, "warning") {
		t.Errorf("info over NFC, which sends nothing secret: %v\n%s", err, out)
	}
	if out, err := execute(t, "-r", "NFC", "--secure", "access", "verify-pin"); err != nil || strings.Contains(out, "warning") {
		t.Errorf("verify-pin under secure messaging: %v\n%s", err, out)
	}

	readers(t) // a contact card
	if out, err := execute(t, "-r", "Reader 0", "access", "verify-pin"); err != nil || strings.Contains(out, "warning") {
		t.Errorf("verify-pin in contact: %v\n%s", err, out)
	}
}

// TestTheNFCWarningComesBeforeThePrompt is a PIN asked for over NFC: the
// warning is given before the prompt, while the PIN can still be kept back.
func TestTheNFCWarningComesBeforeThePrompt(t *testing.T) {
	svc := pcsctest.Use(t)
	svc.AddReader("NFC", &pcsctest.Card{ATR: yubiKeyNFC, Respond: pivtest.NewCard().Respond})
	ask := askSecret
	t.Cleanup(func() { askSecret = ask })
	warnedFirst := false
	askSecret = func(string) ([]byte, error) {
		warnedFirst = cleartext.warned
		return []byte("123456"), nil
	}
	out, err := execute(t, "-r", "NFC", "access", "verify-pin")
	if err != nil || !warnedFirst || strings.Count(out, "warning:") != 1 {
		t.Errorf("warned before the prompt: %v; %v\n%s", warnedFirst, err, out)
	}
}

func TestContactlessATR(t *testing.T) {
	for atr, want := range map[string]bool{
		yubiKeyNFC: true,
		"\x3B\x8F\x80\x01\x54\x4B\x00\x50\x49\x56\x04\x02\x38\x38\x38\x38\x38\x38\x38\x38\x60":         true,  // a Token2 card on an ACR1252
		"\x3B\xFD\x13\x00\x00\x81\x31\xFE\x15\x80\x73\xC0\x21\xC0\x57\x59\x75\x62\x69\x4B\x65\x79\x40": false, // a YubiKey over USB
		"\x3B\x8D": false,
	} {
		if got := contactless([]byte(atr)); got != want {
			t.Errorf("% X: contactless = %v, want %v", atr, got, want)
		}
	}
}
