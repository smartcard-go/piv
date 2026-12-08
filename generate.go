package piv

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"fmt"
	"math/big"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv/internal/wire"
)

// forGeneration reports whether SP 800-73-5 part 2 §3.3.2 lets a key be
// generated in the slot: 9A, 9C, 9D and 9E. The retired key management keys
// are not generated on the card.
func (s Slot) forGeneration() bool {
	return s == SlotAuthentication || s == SlotSignature || s == SlotKeyManagement || s == SlotCardAuthentication
}

// GenerateKey generates a key pair of algorithm alg in slot s with GENERATE
// ASYMMETRIC KEY PAIR, as SP 800-73-5 part 2 §3.3.2 has it, replacing any key
// the slot held, and returns the new key, its public key as the card answered.
// alg is one of [RSA1024], [RSA2048], [RSA3072], [ECCP256] and [ECCP384].
//
// The card wants the administrator authenticated, with
// [Card.AuthenticateAdministrator]. The slot's certificate is left as it was:
// put a new one with [Card.PutCertificate].
func (c *Card) GenerateKey(ctx context.Context, s Slot, alg Algorithm) (*Key, error) {
	if !s.forGeneration() {
		return nil, fmt.Errorf("%w: a key is generated in 9A, 9C, 9D or 9E, not %v", ErrNotForSlot, s)
	}
	switch alg {
	case RSA1024, RSA2048, RSA3072, ECCP256, ECCP384:
	default:
		return nil, fmt.Errorf("%w: %v is not an asymmetric key's algorithm", ErrUnsupportedKey, alg)
	}
	data, err := tlv.Marshal(wire.GenerateKeyPair{Template: wire.ControlReferenceTemplate{Mechanism: wire.AlgorithmID(alg)}})
	if err != nil {
		return nil, err
	}
	cmd := iso7816.Command{INS: wire.INSGenerateKeyPair, P2: byte(s), Data: data, Ne: iso7816.MaxNe}
	resp, err := c.ch.Send(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("piv: generate a key in %v: %w", s, err)
	}
	var answer wire.PublicKey
	if err := tlv.Unmarshal(resp.Data, &answer); err != nil {
		return nil, fmt.Errorf("piv: generate a key in %v: the public key: %w", s, err)
	}
	public, err := parsePublicKey(alg, answer.Template)
	if err != nil {
		return nil, fmt.Errorf("piv: generate a key in %v: the public key: %w", s, err)
	}
	return c.KeyFor(s, public)
}

// parsePublicKey reads a public key of part 2 table 12, of algorithm alg.
func parsePublicKey(alg Algorithm, t wire.PublicKeyTemplate) (crypto.PublicKey, error) {
	switch alg {
	case RSA1024, RSA2048, RSA3072:
		if len(t.Modulus) == 0 || len(t.Exponent) == 0 {
			return nil, errors.New("an RSA key without its modulus (81) and exponent (82)")
		}
		e := new(big.Int).SetBytes(t.Exponent)
		if !e.IsInt64() || e.Int64() >= 1<<31 || e.Int64() < 3 {
			return nil, fmt.Errorf("a public exponent of %v", e)
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(t.Modulus), E: int(e.Int64())}
		if got, err := algorithmOf(pub); err != nil || got != alg {
			return nil, fmt.Errorf("an RSA key of %d bits for %v", pub.N.BitLen(), alg)
		}
		return pub, nil
	case ECCP256:
		return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), t.Point)
	case ECCP384:
		return ecdsa.ParseUncompressedPublicKey(elliptic.P384(), t.Point)
	default:
		return nil, fmt.Errorf("%w: %v is not an asymmetric key's algorithm", ErrUnsupportedKey, alg)
	}
}
