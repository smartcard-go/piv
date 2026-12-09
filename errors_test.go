package piv_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
)

// Each refusal is one a caller can tell by errors.Is.
func TestRefusalsAreMatchable(t *testing.T) {
	c := selected(t, pivtest.NewCard())
	ctx := t.Context()
	for _, tc := range []struct {
		name string
		err  error
		want error
	}{
		{"VERIFY of the PUK", c.VerifyPIN(ctx, piv.PUK, []byte("12345678")), piv.ErrWrongReference},
		{"a PIN to VerifyFinger", c.VerifyFinger(ctx, piv.ApplicationPIN, []byte{1, 2, 3}), piv.ErrWrongReference},
		{"a short PIN", c.VerifyPIN(ctx, piv.ApplicationPIN, []byte("123")), piv.ErrReferenceData},
		{"the PUK to ChangePIN", c.ChangePIN(ctx, piv.PUK, []byte("12345678"), []byte("87654321")), piv.ErrWrongReference},
		{"a slot that is none", second(c.KeyFor(0x01, nil)), piv.ErrNotForSlot},
		{"a certificate of a slot that is none", second(c.Certificate(ctx, 0x01)), piv.ErrNotForSlot},
		{"putting a certificate in a slot that is none", c.DeleteCertificate(ctx, 0x01), piv.ErrNotForSlot},
		{"a short card identifier", second(piv.CapabilityContainer{CardIdentifier: []byte{1}}.MarshalBinary()), piv.ErrLength},
		{"a short FASC-N", second(piv.CHUID{FASCN: []byte{1}}.MarshalBinary()), piv.ErrLength},
		{"an unsupported key", second(c.GenerateKey(ctx, piv.SlotSignature, piv.AES128)), errors.ErrUnsupported},
	} {
		if !errors.Is(tc.err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, tc.err, tc.want)
		}
	}
}

func second[T any](_ T, err error) error { return err }

// A card that answers SELECT with no application property template.
func TestASelectWithoutATemplate(t *testing.T) {
	ok := transmitFunc(func(context.Context, []byte) ([]byte, error) { return []byte{0x90, 0x00}, nil })
	if _, err := piv.Select(t.Context(), ok); !errors.Is(err, piv.ErrNoApplicationTemplate) {
		t.Errorf("Select = %v, want ErrNoApplicationTemplate", err)
	}
}

// Every error says "piv:" once, before the rest, however deep the failure.
func TestErrorsSayPIVOnce(t *testing.T) {
	ctx := t.Context()
	card := pivtest.NewCard()
	card.SetPIN("123456", 3)
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	card.SetKey(piv.SlotSignature, priv)
	card.SetObject(piv.ObjectKeyHistory, []byte{})
	card.SetAlgorithms(piv.CipherSuite2)
	c := selected(t, card)
	key, err := c.KeyFor(piv.SlotSignature, priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("message"))
	pin := func(s string) piv.KeyOption {
		return piv.WithPIN(func(context.Context, piv.Reference) ([]byte, error) { return []byte(s), nil })
	}
	unsigned := piv.CHUID{FASCN: make([]byte, 25), Expiry: time.Now()}
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"an empty slot", second(c.Certificate(ctx, piv.SlotAuthentication))},
		{"an empty object", second(c.Get[piv.KeyHistory](ctx))},
		{"a wrong PIN to sign", second(key.Sign(ctx, digest[:], crypto.SHA256, pin("654321")))},
		{"a malformed PIN to sign", second(key.Sign(ctx, digest[:], crypto.SHA256, pin("1")))},
		{"a malformed PIN", c.VerifyPIN(ctx, piv.ApplicationPIN, []byte("1"))},
		{"an element too long to put", c.Put(ctx, &piv.PrintedInformation{Name: strings.Repeat("x", 200), Expiry: time.Now()})},
		{"a finger with no BIT", c.VerifyFinger(ctx, piv.PrimaryFingerOCC, []byte{1, 2, 3})},
		{"an unsigned CHUID", second2(unsigned.VerifySignature(x509.VerifyOptions{}))},
		{"a biometric of an unsigned CHUID", second(piv.FacialImage{}.VerifySignature(unsigned, x509.VerifyOptions{}))},
		{"secure messaging with no signer", second(c.SecureMessaging(ctx, piv.SecureMessagingOptions{}))},
		{"a wrong administration key", c.AuthenticateAdministrator(ctx, piv.AES128, make([]byte, 16))},
		{"a slot that is none", second(c.KeyFor(0x01, priv.Public()))},
	} {
		switch {
		case tc.err == nil:
			t.Errorf("%s: no error", tc.name)
		case !strings.HasPrefix(tc.err.Error(), "piv: ") || strings.Count(tc.err.Error(), "piv:") != 1:
			t.Errorf("%s: %q says piv: other than once, first", tc.name, tc.err)
		}
	}
	if !errors.Is(second(c.Get[piv.KeyHistory](ctx)), piv.ErrEmpty) || !errors.Is(second(c.Get[piv.KeyHistory](ctx)), piv.ErrNotFound) {
		t.Error("an empty object is not ErrEmpty and ErrNotFound")
	}
}

func second2[T, U any](_ T, _ U, err error) error { return err }

// A program tells the card's refusals apart with this package alone.
func TestTheCardsRefusalsByThisPackagesNames(t *testing.T) {
	card := pivtest.NewCard()
	card.SetPIN("123456", 3)
	c := selected(t, card)
	if _, err := c.Certificate(t.Context(), piv.SlotAuthentication); !errors.Is(err, piv.ErrNotFound) {
		t.Errorf("an empty slot: %v", err)
	}
	err := c.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte("654321"))
	s, ok := errors.AsType[piv.Status](err)
	if n, wrong := s.RetriesLeft(); !ok || !wrong || n != 2 || !errors.Is(err, piv.ErrVerificationFailed) {
		t.Errorf("a wrong PIN: %v", err)
	}
}
