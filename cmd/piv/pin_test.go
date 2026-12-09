package main

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/smartcard-go/piv"
)

// answer stands in for the terminal: each prompt gets the next of answers,
// and the test fails if more are asked for.
func answer(t *testing.T, answers ...string) {
	t.Helper()
	ask := askSecret
	t.Cleanup(func() { askSecret = ask })
	askSecret = func(prompt string) ([]byte, error) {
		if len(answers) == 0 {
			t.Errorf("asked %q with no answer left", prompt)
			return nil, errors.New("no answer")
		}
		a := answers[0]
		answers = answers[1:]
		return []byte(a), nil
	}
}

func TestPINVerifyAsksForThePIN(t *testing.T) {
	card := readers(t)
	answer(t, "123456")
	out, err := execute(t, "access", "verify-pin", "--reader", "Reader 0")
	if err != nil {
		t.Fatal(err)
	}
	if out != "application PIN (80) verified\n" {
		t.Errorf("out = %q", out)
	}
	if !card.Verified(piv.ApplicationPIN) {
		t.Error("the card did not verify the PIN")
	}
}

func TestPINVerifyReadsTheEnvironment(t *testing.T) {
	card := readers(t)
	answer(t)
	t.Setenv("PIV_PIN", "123456")
	if _, err := execute(t, "access", "verify-pin", "--reader", "Reader 0"); err != nil {
		t.Fatal(err)
	}
	if !card.Verified(piv.ApplicationPIN) {
		t.Error("the card did not verify the PIN")
	}
}

func TestAWrongPINSaysHowManyTriesAreLeft(t *testing.T) {
	readers(t)
	t.Setenv("PIV_PIN", "000000")
	_, err := execute(t, "access", "verify-pin", "--reader", "Reader 0")
	if err == nil || err.Error() != "wrong application PIN (80): 2 tries left" {
		t.Errorf("err = %v", err)
	}
}

func TestABlockedPINPointsAtUnblock(t *testing.T) {
	card := readers(t)
	card.SetPIN("123456", 1)
	t.Setenv("PIV_PIN", "000000")
	_, _ = execute(t, "access", "verify-pin", "--reader", "Reader 0")
	_, err := execute(t, "access", "verify-pin", "--reader", "Reader 0")
	if err == nil || !strings.Contains(err.Error(), "piv access unblock-pin") {
		t.Errorf("err = %v", err)
	}
	out, err := execute(t, "access", "status", "--reader", "Reader 0")
	if err != nil || !says(out, "application PIN blocked") {
		t.Errorf("status = %q, %v", out, err)
	}
}

func TestPINStatusShowsBothPINs(t *testing.T) {
	card := readers(t)
	card.SetGlobalPIN("112233", 5, true)
	out, err := execute(t, "access", "status", "--reader", "Reader 0")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"application PIN 3 tries left", "global PIN 5 tries left asked for first"} {
		if !says(out, want) {
			t.Errorf("status does not say %q:\n%s", want, out)
		}
	}
}

func TestPINVerifyTakesThePrimaryPINUnlessTold(t *testing.T) {
	card := readers(t)
	card.SetGlobalPIN("112233", 5, true)
	t.Setenv("PIV_PIN", "112233")
	if _, err := execute(t, "access", "verify-pin", "--reader", "Reader 0"); err != nil || !card.Verified(piv.GlobalPIN) {
		t.Errorf("the Global PIN was not verified: %v", err)
	}
	t.Setenv("PIV_PIN", "123456")
	if _, err := execute(t, "access", "verify-pin", "--application", "--reader", "Reader 0"); err != nil || !card.Verified(piv.ApplicationPIN) {
		t.Errorf("the application PIN was not verified: %v", err)
	}
	if _, err := execute(t, "access", "verify-pin", "--application", "--global", "--reader", "Reader 0"); err == nil {
		t.Error("both flags were taken")
	}
}

func TestPINChangeAsksForTheNewPINTwice(t *testing.T) {
	card := readers(t)
	answer(t, "123456", "24681357", "24681357")
	out, err := execute(t, "access", "change-pin", "--reader", "Reader 0")
	if err != nil {
		t.Fatal(err)
	}
	if out != "application PIN (80) changed\n" {
		t.Errorf("out = %q", out)
	}
	t.Setenv("PIV_PIN", "24681357")
	if _, err := execute(t, "access", "verify-pin", "--reader", "Reader 0"); err != nil || !card.Verified(piv.ApplicationPIN) {
		t.Errorf("the new PIN does not verify: %v", err)
	}
}

func TestPINChangeRefusesEntriesThatDiffer(t *testing.T) {
	card := readers(t)
	answer(t, "123456", "24681357", "24681358")
	if _, err := execute(t, "access", "change-pin", "--reader", "Reader 0"); err == nil || !strings.Contains(err.Error(), "differ") {
		t.Errorf("err = %v", err)
	}
	if card.Retries(piv.ApplicationPIN) != 3 {
		t.Error("the card was sent something")
	}
}

func TestPINUnblockWithThePUK(t *testing.T) {
	card := readers(t)
	card.SetPIN("123456", 1)
	t.Setenv("PIV_PIN", "000000")
	_, _ = execute(t, "access", "verify-pin", "--reader", "Reader 0")
	t.Setenv("PIV_PUK", "12345678")
	t.Setenv("PIV_NEW_PIN", "987654")
	out, err := execute(t, "access", "unblock-pin", "--reader", "Reader 0")
	if err != nil {
		t.Fatal(err)
	}
	if out != "application PIN (80) set and unblocked\n" {
		t.Errorf("out = %q", out)
	}
	t.Setenv("PIV_PIN", "987654")
	if _, err := execute(t, "access", "verify-pin", "--reader", "Reader 0"); err != nil {
		t.Errorf("the new PIN does not verify: %v", err)
	}
}

func TestPUKChange(t *testing.T) {
	readers(t)
	t.Setenv("PIV_PUK", "12345678")
	t.Setenv("PIV_NEW_PUK", "87654321")
	if out, err := execute(t, "access", "change-puk", "--reader", "Reader 0"); err != nil || out != "PUK (81) changed\n" {
		t.Fatalf("puk change = %q, %v", out, err)
	}
	t.Setenv("PIV_NEW_PUK", "11111111")
	_, err := execute(t, "access", "change-puk", "--reader", "Reader 0")
	if err == nil || err.Error() != "wrong PUK (81): 2 tries left" {
		t.Errorf("the old PUK: %v", err)
	}
}

func TestInfoShowsTheTriesLeft(t *testing.T) {
	readers(t)
	out, err := execute(t, "info", "--reader", "Reader 0")
	if err != nil {
		t.Fatal(err)
	}
	if !says(out, "Access NAME STATUS DETAILS application PIN 3 tries left") {
		t.Errorf("info:\n%s", out)
	}
}

// TestNoTerminalNamesTheVariable is a PIN asked for where there is no
// terminal: said in one line, naming the variable to set, however deep in an
// operation the card asked for it.
func TestNoTerminalNamesTheVariable(t *testing.T) {
	card := readers(t)
	card.GenerateKey(piv.SlotAuthentication, piv.ECCP256)
	ask := askSecret
	t.Cleanup(func() { askSecret = ask })
	askSecret = func(string) ([]byte, error) { return nil, errNoTerminal }
	const want = "application PIN (80): no terminal to ask on; set PIV_PIN"
	for _, args := range [][]string{
		{"access", "verify-pin"},
		{"keys", "sign", "9a", file(t, "data", []byte("Hello world\n")), "--out", filepath.Join(t.TempDir(), "sig")},
	} {
		_, err := execute(t, append([]string{"--reader", "Reader 0"}, args...)...)
		if err == nil || reason(err) != want {
			t.Errorf("%v: %v, want %q", args, err, want)
		}
	}
}
