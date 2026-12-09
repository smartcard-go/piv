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
// alg is one of [RSA1024], [RSA2048], [RSA3072], [ECCP256] and [ECCP384].
//
// The card wants the administrator authenticated, with
// [Card.AuthenticateAdministrator]. The slot's certificate is left as it was:
// put a new one with [Card.PutCertificate].
func (c *Card) GenerateKey(ctx context.Context, s Slot, alg Algorithm) (*Key, error) {
	if !s.Generation() {
		return nil, errorf("%w: a key is generated in 9A, 9C, 9D or 9E, not %v", ErrNotForSlot, s)
	}
	a, ok := keyAlgorithmFor(alg)
	if !ok {
		return nil, errorf("%w: %v is not an asymmetric key's algorithm", ErrUnsupportedKey, alg)
	}
	data, err := tlv.Marshal(wire.GenerateKeyPair{Template: wire.ControlReferenceTemplate{Mechanism: wire.AlgorithmID(alg)}})
	if err != nil {
		return nil, err
	}
	cmd := iso7816.Command{INS: wire.INSGenerateKeyPair, P2: byte(s), Data: data, Ne: iso7816.MaxNe}
	resp, err := c.ch.Send(ctx, cmd)
	if err != nil {
		return nil, errorf("generate a key in %v: %w", s, err)
	}
	var answer wire.PublicKey
	if err := tlv.Unmarshal(resp.Data, &answer); err != nil {
		return nil, errorf("generate a key in %v: the public key: %w", s, err)
	}
	public, err := a.parse(answer.Template)
	if err != nil {
		return nil, errorf("generate a key in %v: the public key: %w", s, err)
	}
	return c.KeyFor(s, public)
}
