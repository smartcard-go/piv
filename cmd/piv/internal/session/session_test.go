package session_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/pcsc/pcsctest"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/cmd/piv/internal/clierr"
	"github.com/smartcard-go/piv/cmd/piv/internal/session"
	"github.com/smartcard-go/piv/pivtest"
)

func TestContactlessATR(t *testing.T) {
	const yubiKeyNFC = "\x3B\x8D\x80\x01\x80\x73\xC0\x21\xC0\x57\x59\x75\x62\x69\x4B\x65\x79\xF9"
	for atr, want := range map[string]bool{
		yubiKeyNFC: true,
		"\x3B\x8F\x80\x01\x54\x4B\x00\x50\x49\x56\x04\x02\x38\x38\x38\x38\x38\x38\x38\x38\x60":         true,
		"\x3B\xFD\x13\x00\x00\x81\x31\xFE\x15\x80\x73\xC0\x21\xC0\x57\x59\x75\x62\x69\x4B\x65\x79\x40": false,
		"\x3B\x8D": false,
	} {
		if got := session.Contactless([]byte(atr)); got != want {
			t.Errorf("% X: Contactless = %v, want %v", atr, got, want)
		}
	}
}

func TestSymmetricAlgorithms(t *testing.T) {
	algs, err := session.SymmetricAlgorithms(0, "key", make([]byte, 24))
	if err != nil || len(algs) != 2 || algs[0] != piv.AES192 || algs[1] != piv.TripleDES {
		t.Errorf("24-byte key = %v, %v", algs, err)
	}
	if algs, err := session.SymmetricAlgorithms(0, "key", make([]byte, 16)); err != nil || len(algs) != 1 || algs[0] != piv.AES128 {
		t.Errorf("16-byte key = %v, %v", algs, err)
	}
	if algs, err := session.SymmetricAlgorithms(0, "key", make([]byte, 32)); err != nil || len(algs) != 1 || algs[0] != piv.AES256 {
		t.Errorf("32-byte key = %v, %v", algs, err)
	}
	if algs, err := session.SymmetricAlgorithms(piv.TripleDES, "key", make([]byte, 24)); err != nil || len(algs) != 1 || algs[0] != piv.TripleDES {
		t.Errorf("explicit alg = %v, %v", algs, err)
	}
	if _, err := session.SymmetricAlgorithms(0, "key", make([]byte, 10)); err == nil {
		t.Error("10-byte key accepted")
	}
}

func TestPickReaderAndStatuses(t *testing.T) {
	svc := pcsctest.Use(t)
	card := pivtest.NewCard()
	svc.AddReader("Empty Reader", nil)
	svc.AddReader("YubiKey 5", &pcsctest.Card{ATR: "\x3B\xFD", Respond: card.Respond})
	svc.AddReader("YubiKey 5C", &pcsctest.Card{ATR: "\x3B\x00", Respond: func([]byte) ([]byte, error) { return []byte{0x6A, 0x82}, nil }})

	var errBuf bytes.Buffer
	s := session.New(session.Config{Trace: true, ErrWriter: &errBuf})
	r, err := s.PickReader(t.Context())
	if err != nil || string(r) != "YubiKey 5" {
		t.Fatalf("auto PickReader = %q, %v", r, err)
	}

	s.Config.Reader = "1"
	if r, err := s.PickReader(t.Context()); err != nil || string(r) != "YubiKey 5" {
		t.Errorf("index PickReader = %q, %v", r, err)
	}
	s.Config.Reader = "9"
	if _, err := s.PickReader(t.Context()); clierr.ExitCode(err) != clierr.ExitUsage {
		t.Errorf("out-of-range index = %v", err)
	}
	s.Config.Reader = "empty"
	if r, err := s.PickReader(t.Context()); err != nil || string(r) != "Empty Reader" {
		t.Errorf("substring PickReader = %q, %v", r, err)
	}
	s.Config.Reader = "yubikey"
	if _, err := s.PickReader(t.Context()); clierr.ExitCode(err) != clierr.ExitUsage {
		t.Errorf("ambiguous substring = %v", err)
	}
	s.Config.Reader = "missing"
	if _, err := s.PickReader(t.Context()); clierr.ExitCode(err) != clierr.ExitUsage {
		t.Errorf("missing substring = %v", err)
	}
}

func TestPickReaderMultipleAndZeroPIVCards(t *testing.T) {
	svc := pcsctest.Use(t)
	svc.AddReader("Empty", nil)
	s := session.New(session.Config{})
	if _, err := s.PickReader(t.Context()); !errors.Is(err, clierr.ErrNoCard) {
		t.Errorf("no PIV card = %v, want ErrNoCard", err)
	}

	svc.AddReader("Card A", &pcsctest.Card{ATR: "\x3B\xFD", Respond: pivtest.NewCard().Respond})
	svc.AddReader("Card B", &pcsctest.Card{ATR: "\x3B\xFD", Respond: pivtest.NewCard().Respond})
	if _, err := s.PickReader(t.Context()); clierr.ExitCode(err) != clierr.ExitUsage {
		t.Errorf("multiple PIV cards = %v, want usage error", err)
	}
}

func TestSecretsAndAdministrationKey(t *testing.T) {
	s := session.New(session.Config{})
	s.AskSecret = func(string) ([]byte, error) { return nil, clierr.ErrNoTerminal }

	if _, err := s.Secret("PIV_TEST_UNSET", "PIN: "); !errors.Is(err, clierr.ErrNoTerminal) {
		t.Errorf("no terminal = %v", err)
	}
	t.Setenv("PIV_MANAGEMENT_KEY", hex.EncodeToString(pivtest.DefaultAdministrationKey))
	if k, err := s.AdministrationKey(); err != nil || !bytes.Equal(k, pivtest.DefaultAdministrationKey) {
		t.Errorf("legacy PIV_MANAGEMENT_KEY = %x, %v", k, err)
	}

	answers := [][]byte{[]byte("123456"), []byte("123456")}
	s.AskSecret = func(string) ([]byte, error) {
		v := answers[0]
		answers = answers[1:]
		return v, nil
	}
	if v, err := s.NewSecret("PIV_TEST_NEW", "new PIN: "); err != nil || string(v) != "123456" {
		t.Errorf("NewSecret match = %q, %v", v, err)
	}
	answers = [][]byte{[]byte("123456"), []byte("654321")}
	if _, err := s.NewSecret("PIV_TEST_NEW", "new PIN: "); err == nil {
		t.Error("NewSecret accepted mismatched entries")
	}
	s.AskSecret = func(string) ([]byte, error) { return []byte("zzzz"), nil }
	if _, err := s.HexKey("PIV_TEST_HEX", "key"); err == nil {
		t.Error("HexKey accepted invalid hex")
	}
}

func TestConfirmAdministerAndReadGuarded(t *testing.T) {
	svc := pcsctest.Use(t)
	card := pivtest.NewCard()
	svc.AddReader("Reader 0", &pcsctest.Card{ATR: "\x3B\xFD", Respond: card.Respond})

	var errBuf bytes.Buffer
	s := session.New(session.Config{Trace: true, ErrWriter: &errBuf})
	s.IsTerminal = func(io.Writer) bool { return false }
	s.AskConfirm = func(string) bool { return false }
	if err := s.Confirm(false, "overwrite?"); clierr.ExitCode(err) != clierr.ExitUsage {
		t.Errorf("Confirm declined = %v", err)
	}
	if err := s.Confirm(true, "overwrite?"); err != nil {
		t.Errorf("Confirm forced = %v", err)
	}

	t.Setenv("PIV_ADMIN_KEY", hex.EncodeToString(pivtest.DefaultAdministrationKey))
	t.Setenv("PIV_PIN", "123456")
	err := s.Administered(t.Context(), 0, func(c *piv.Card) error {
		prompt := &session.PINPrompt{Session: s}
		_, err := session.ReadGuarded(t.Context(), c, prompt, piv.ObjectPrintedInformation, func() ([]byte, error) {
			return c.Object(t.Context(), piv.ObjectPrintedInformation)
		})
		if !errors.Is(err, piv.ErrNotFound) {
			return err
		}
		return s.ConfirmReplace(t.Context(), c, piv.SlotAuthentication, false, "replace")
	})
	if err != nil {
		t.Fatalf("Administered: %v", err)
	}
	if !strings.Contains(errBuf.String(), "(secret)") && !strings.Contains(errBuf.String(), "secret)") {
		t.Errorf("expected redacted secret in trace:\n%s", errBuf.String())
	}
}

func TestExplainReaderErrorAndExplainPIN(t *testing.T) {
	if session.ExplainReaderError(pcsc.ErrNoSmartcard) != "no card" ||
		session.ExplainReaderError(pcsc.ErrSharingViolation) == "" ||
		session.ExplainReaderError(pcsc.ErrUnresponsiveCard) == "" ||
		session.ExplainReaderError(clierr.ErrNoCard) != "no PIV application" {
		t.Error("ExplainReaderError mismatch")
	}
	if !strings.Contains(session.ExplainPIN(piv.ApplicationPIN, piv.ErrBlocked).Error(), "unblock-pin") {
		t.Error("ExplainPIN blocked application PIN mismatch")
	}
	if !strings.Contains(session.ExplainPIN(piv.PUK, piv.ErrBlocked).Error(), "PUK is blocked") {
		t.Error("ExplainPIN blocked PUK mismatch")
	}
	if !strings.Contains(session.ExplainPIN(piv.GlobalPIN, piv.ErrReferenceDataNotFound).Error(), "no global PIN") {
		t.Error("ExplainPIN missing global PIN mismatch")
	}
	if !strings.Contains(session.NotHeld(piv.ObjectCHUID, piv.ErrEmpty).Error(), "is empty") {
		t.Error("NotHeld empty mismatch")
	}
}
