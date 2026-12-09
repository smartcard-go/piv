package piv_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/iso7816test"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
)

func TestVerifyTheApplicationPIN(t *testing.T) {
	card := pivtest.NewCard()
	c := selected(t, card)
	if err := c.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte("123456")); err != nil {
		t.Fatal(err)
	}
	if !card.Verified(piv.ApplicationPIN) {
		t.Error("the card's security status is not set")
	}
	st, err := c.VerificationStatus(t.Context(), piv.ApplicationPIN)
	if err != nil || !st.Verified {
		t.Errorf("VerificationStatus = %+v, %v", st, err)
	}
}

// The padded PIN on the wire is §2.4.3's example: 31 32 33 34 35 36 FF FF.
func TestAPINIsPaddedWithFF(t *testing.T) {
	card := iso7816test.NewReplay(
		iso7816test.Exchange{Command: "00 A4 04 00 09 A0 00 00 03 08 00 00 10 00 00", Response: "61 11 4F 06 00 00 10 00 01 00 79 07 4F 05 A0 00 00 03 08 90 00"},
		iso7816test.Exchange{Command: "00 20 00 80 08 313233343536 FFFF", Response: "90 00"},
	)
	c, err := piv.Select(t.Context(), card)
	if err != nil {
		t.Fatal(err)
	}
	pin := []byte("123456")
	if err := c.VerifyPIN(t.Context(), piv.ApplicationPIN, pin); err != nil {
		t.Fatal(err)
	}
	if string(pin) != "123456" {
		t.Error("the caller's PIN was changed")
	}
	if err := card.Done(); err != nil {
		t.Error(err)
	}
}

func TestAWrongPINCostsATryAndSaysHowManyRemain(t *testing.T) {
	card := pivtest.NewCard()
	c := selected(t, card)
	err := c.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte("654321"))
	s, ok := errors.AsType[iso7816.Status](err)
	if n, failed := s.RetriesLeft(); !ok || !failed || n != 2 || !errors.Is(err, iso7816.ErrVerificationFailed) {
		t.Fatalf("Verify = %v, want a failed verification with 2 tries left", err)
	}
	if r, ok := piv.VerificationStatusOf(err); !ok || r.Retries != 2 || r.Blocked {
		t.Errorf("VerificationStatusOf = %+v, %v", r, ok)
	}
	st, err := c.VerificationStatus(t.Context(), piv.ApplicationPIN)
	if err != nil || st.Verified || st.Retries != 2 || st.Blocked {
		t.Errorf("VerificationStatus = %+v, %v", st, err)
	}
	if err := c.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte("123456")); err != nil || card.Retries(piv.ApplicationPIN) != 3 {
		t.Errorf("the right PIN did not reset the counter: %v, %d left", err, card.Retries(piv.ApplicationPIN))
	}
}

func TestABlockedPIN(t *testing.T) {
	card := pivtest.NewCard()
	card.SetPIN("123456", 1)
	c := selected(t, card)
	err := c.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte("000000"))
	if r, ok := piv.VerificationStatusOf(err); !ok || !r.Blocked || r.Retries != 0 {
		t.Errorf("VerificationStatusOf the last try = %+v, %v", r, ok)
	}
	err = c.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte("123456"))
	if !errors.Is(err, iso7816.ErrAuthenticationBlocked) {
		t.Errorf("Verify of a blocked PIN = %v, want ErrAuthenticationBlocked", err)
	}
	if r, ok := piv.VerificationStatusOf(err); !ok || !r.Blocked {
		t.Errorf("VerificationStatusOf a blocked PIN = %+v, %v", r, ok)
	}
	if _, ok := piv.VerificationStatusOf(iso7816.ErrFileNotFound); ok {
		t.Error("VerificationStatusOf an error that is no refusal is ok")
	}
	st, err := c.VerificationStatus(t.Context(), piv.ApplicationPIN)
	if err != nil || !st.Blocked || st.Retries != 0 {
		t.Errorf("VerificationStatus = %+v, %v", st, err)
	}
}

// §2.4.3: a PIN is 6 to 8 ASCII digits, a PUK exactly 8 bytes. What breaks
// that is refused before anything reaches the card.
func TestMalformedReferenceDataIsNotSent(t *testing.T) {
	card := iso7816test.NewReplay(iso7816test.Exchange{
		Command:  "00 A4 04 00 09 A0 00 00 03 08 00 00 10 00 00",
		Response: "61 11 4F 06 00 00 10 00 01 00 79 07 4F 05 A0 00 00 03 08 90 00",
	})
	c, err := piv.Select(t.Context(), card)
	if err != nil {
		t.Fatal(err)
	}
	for name, pin := range map[string]string{"five digits": "12345", "nine digits": "123456789", "a letter": "12345a", "empty": ""} {
		if err := c.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte(pin)); !errors.Is(err, piv.ErrReferenceData) {
			t.Errorf("%s: Verify = %v, want ErrReferenceData", name, err)
		}
	}
	if err := c.UnblockPIN(t.Context(), []byte("1234567"), []byte("123456")); !errors.Is(err, piv.ErrReferenceData) {
		t.Errorf("a PUK of 7 bytes: %v", err)
	}
	if err := c.VerifyPIN(t.Context(), piv.PUK, []byte("12345678")); err == nil {
		t.Error("VERIFY was sent the PUK")
	}
	if err := card.Done(); err != nil {
		t.Error(err)
	}
}

func TestResetSecurityStatus(t *testing.T) {
	card := pivtest.NewCard()
	c := selected(t, card)
	if err := c.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte("123456")); err != nil {
		t.Fatal(err)
	}
	if err := c.ResetSecurityStatus(t.Context(), piv.ApplicationPIN); err != nil {
		t.Fatal(err)
	}
	if card.Verified(piv.ApplicationPIN) || card.Retries(piv.ApplicationPIN) != 3 {
		t.Error("the status was not reset, or the counter was touched")
	}
}

func TestChangeThePINAndThePUK(t *testing.T) {
	card := pivtest.NewCard()
	c := selected(t, card)
	if err := c.ChangePIN(t.Context(), piv.ApplicationPIN, []byte("123456"), []byte("24681357")); err != nil {
		t.Fatal(err)
	}
	if err := c.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte("24681357")); err != nil {
		t.Errorf("the new PIN does not verify: %v", err)
	}
	if err := c.ChangePUK(t.Context(), []byte("12345678"), []byte{0x00, 0xFF, 0x10, 0x80, 0x7F, 0x01, 0xFE, 0x02}); err != nil {
		t.Errorf("a PUK of any 8 bytes was refused: %v", err)
	}
	err := c.ChangePIN(t.Context(), piv.ApplicationPIN, []byte("000000"), []byte("111111"))
	if !errors.Is(err, iso7816.ErrVerificationFailed) || card.Retries(piv.ApplicationPIN) != 2 {
		t.Errorf("a wrong current PIN: %v, %d left", err, card.Retries(piv.ApplicationPIN))
	}
}

func TestUnblockPIN(t *testing.T) {
	card := pivtest.NewCard()
	card.SetPIN("123456", 1)
	c := selected(t, card)
	_ = c.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte("000000"))
	if err := c.UnblockPIN(t.Context(), []byte("12345678"), []byte("987654")); err != nil {
		t.Fatal(err)
	}
	if card.Verified(piv.ApplicationPIN) {
		t.Error("RESET RETRY COUNTER set the PIN's security status, which it leaves alone")
	}
	if err := c.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte("987654")); err != nil {
		t.Errorf("the new PIN does not verify: %v", err)
	}
	err := c.UnblockPIN(t.Context(), []byte("87654321"), []byte("123456"))
	if !errors.Is(err, iso7816.ErrVerificationFailed) || card.Retries(piv.PUK) != 2 {
		t.Errorf("a wrong PUK: %v, %d left", err, card.Retries(piv.PUK))
	}
}

func TestTheGlobalPINIsOnlyThereWhereDiscoverySaysSo(t *testing.T) {
	c := selected(t, pivtest.NewCard())
	if err := c.VerifyPIN(t.Context(), piv.GlobalPIN, []byte("123456")); !errors.Is(err, iso7816.ErrReferenceDataNotFound) {
		t.Errorf("Verify of a Global PIN the card has not = %v, want 6A88", err)
	}
	if ref, err := c.PrimaryPIN(t.Context()); err != nil || ref != piv.ApplicationPIN {
		t.Errorf("PrimaryPIN = %v, %v", ref, err)
	}

	card := pivtest.NewCard()
	card.SetGlobalPIN("112233", 5, true)
	c = selected(t, card)
	if ref, err := c.PrimaryPIN(t.Context()); err != nil || ref != piv.GlobalPIN {
		t.Errorf("PrimaryPIN = %v, %v; want the Global PIN", ref, err)
	}
	if err := c.VerifyPIN(t.Context(), piv.GlobalPIN, []byte("112233")); err != nil {
		t.Errorf("Verify of the Global PIN = %v", err)
	}
}

// Table 3's PIN-guarded objects need a verified PIN.
func TestAGuardedObjectNeedsThePIN(t *testing.T) {
	card := pivtest.NewCard()
	card.SetObject(piv.ObjectPrintedInformation, tlv.Append(nil, 0x01, []byte("A. Person")))
	c := selected(t, card)
	if _, err := c.Object(t.Context(), piv.ObjectPrintedInformation); !errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
		t.Fatalf("Object = %v, want ErrSecurityNotSatisfied", err)
	}
	if err := c.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte("123456")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Object(t.Context(), piv.ObjectPrintedInformation); err != nil {
		t.Errorf("after the PIN: %v", err)
	}
}

// §3.1.1: an AID the card does not support leaves PIV selected, and its
// security status as it was.
func TestSelectingAnUnknownAIDLeavesTheStatus(t *testing.T) {
	card := pivtest.NewCard()
	c := selected(t, card)
	if err := c.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte("123456")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Channel().Send(t.Context(), iso7816.Select([]byte{0xA0, 0x00, 0x00, 0x09, 0x99})); !errors.Is(err, iso7816.ErrFileNotFound) {
		t.Fatalf("SELECT of an unknown AID = %v", err)
	}
	if !card.Verified(piv.ApplicationPIN) {
		t.Error("the security status was lost")
	}
}

// A key that wants the PIN each time reads the Discovery Object once, not
// each time it signs; and again after a new one is put.
func TestThePrimaryPINIsReadOnce(t *testing.T) {
	card := pivtest.NewCard()
	card.SetPIN("123456", 3)
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	card.SetKey(piv.SlotSignature, priv)
	var reads int
	counted := transmitFunc(func(ctx context.Context, command []byte) ([]byte, error) {
		if len(command) > 8 && command[1] == piv.INSGetData && command[7] == 0x7E { // 5C 01 7E
			reads++
		}
		return card.Transmit(ctx, command)
	})
	c, err := piv.Select(t.Context(), counted)
	if err != nil {
		t.Fatal(err)
	}
	key, err := c.KeyFor(piv.SlotSignature, priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	ask := piv.WithPIN(func(context.Context, piv.Reference) ([]byte, error) { return []byte("123456"), nil })
	digest := sha256.Sum256([]byte("message"))
	for range 3 {
		if _, err := key.Sign(t.Context(), digest[:], crypto.SHA256, ask); err != nil {
			t.Fatal(err)
		}
	}
	if reads != 1 {
		t.Errorf("the Discovery Object read %d times, want once", reads)
	}
	if err := c.AuthenticateAdministrator(t.Context(), piv.AES128, pivtest.DefaultAdministrationKey); err != nil {
		t.Fatal(err)
	}
	if err := c.Put(t.Context(), &piv.Discovery{AID: []byte{0xA0}, ApplicationPIN: true, GlobalPIN: true, GlobalPINPrimary: true}); err != nil {
		t.Fatal(err)
	}
	if ref, err := c.PrimaryPIN(t.Context()); err != nil || ref != piv.GlobalPIN || reads != 2 {
		t.Errorf("PrimaryPIN after a new Discovery Object = %v, %v, %d reads", ref, err, reads)
	}
}
