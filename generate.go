package piv

import (
	"context"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv/internal/wire"
)

// GenerateKey generates a key pair of algorithm alg in slot s with GENERATE
// ASYMMETRIC KEY PAIR, as SP 800-73-5 part 2 §3.3.2 has it, replacing any key
// the slot held, and returns the new key, its public key as the card answered.
// alg is one of [RSA1024], [RSA2048], [RSA3072], [ECCP256] and [ECCP384], or
// one [WithKeyAlgorithms] gives. [WithGenerationElements] adds elements of a
// card maker's to the command.
//
// The card wants the administrator authenticated, with
// [Card.AuthenticateAdministrator]. The slot's certificate is left as it was:
// put a new one with [Card.PutCertificate].
func (c *Card) GenerateKey(ctx context.Context, s Slot, alg Algorithm, o ...Option) (*Key, error) {
	if !s.Generation() {
		return nil, errorf("%w: a key is generated in 9A, 9C, 9D or 9E, not %v", ErrNotForSlot, s)
	}
	algorithms := c.keyAlgorithms(o)
	a, ok := keyAlgorithmFor(alg, algorithms)
	if !ok {
		return nil, errorf("%w: %v is not an asymmetric key's algorithm", ErrUnsupportedKey, alg)
	}
	// The control reference template, AC: the mechanism (80), then any
	// elements of the card maker's, which the package does not look into.
	template := append(tlv.Append(nil, 0x80, []byte{byte(alg)}), optionsOf(o).generation...)
	cmd := iso7816.Command{INS: wire.INSGenerateKeyPair, P2: byte(s), Data: tlv.Append(nil, 0xAC, template), Ne: iso7816.MaxNe}
	resp, err := c.ch.Send(ctx, cmd)
	if err != nil {
		return nil, errorf("generate a key in %v: %w", s, err)
	}
	t, err := parsePublicKeyTemplate(resp.Data)
	if err != nil {
		return nil, errorf("generate a key in %v: the public key: %w", s, err)
	}
	public, err := a.ParsePublicKey(t)
	if err != nil {
		return nil, errorf("generate a key in %v: the public key: %w", s, err)
	}
	return c.KeyFor(s, public, WithKeyAlgorithms(algorithms...))
}

// parsePublicKeyTemplate reads the public key template, 7F49, part 2 table
// 12, that GENERATE ASYMMETRIC KEY PAIR answers with.
func parsePublicKeyTemplate(data []byte) (PublicKeyTemplate, error) {
	obj, _, err := tlv.Decode(data)
	switch {
	case err != nil:
		return PublicKeyTemplate{}, err
	case obj.Tag != 0x7F49:
		return PublicKeyTemplate{}, errorf("a template tagged %v, not 7F49", obj.Tag)
	}
	var w wire.PublicKeyTemplate
	if err := tlv.Unmarshal(obj.Value, &w); err != nil {
		return PublicKeyTemplate{}, err
	}
	return PublicKeyTemplate{Modulus: w.Modulus, Exponent: w.Exponent, Point: w.Point, Raw: obj.Value}, nil
}
