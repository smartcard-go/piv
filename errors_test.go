package piv_test

import (
	"context"
	"errors"
	"testing"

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
		{"VERIFY of the PUK", c.Verify(ctx, piv.PUK, []byte("12345678")), piv.ErrWrongReference},
		{"a PIN to VerifyFinger", c.VerifyFinger(ctx, piv.ApplicationPIN, []byte{1, 2, 3}), piv.ErrWrongReference},
		{"a short PIN", c.Verify(ctx, piv.ApplicationPIN, []byte("123")), piv.ErrReferenceData},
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
