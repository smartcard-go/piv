package piv

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"math/big"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv/internal/wire"
)

// GenerateKey generates a key pair of algorithm alg in slot s with GENERATE
// ASYMMETRIC KEY PAIR, as SP 800-73-5 part 2 §3.3.2 has it, replacing any key
// the slot held, and returns the new key, its public key as the card answered.
// alg is one of [RSA1024], [RSA2048], [RSA3072], [ECCP256] and [ECCP384], or
// one registered with [RegisterKeyAlgorithm]. [WithGenerationElements] adds
// elements of a card maker's to the command.
//
// The card wants the administrator authenticated, with
// [Card.AuthenticateAdministrator]. The slot's certificate is left as it was:
// put a new one with [Card.PutCertificate].
func (c *Card) GenerateKey(ctx context.Context, s Slot, alg Algorithm, o ...Option) (*Key, error) {
	if !s.Generation() {
		return nil, errorf("%w: a key is generated in 9A, 9C, 9D or 9E, not %v", ErrNotForSlot, s)
	}
	if !asymmetric(alg) {
		return nil, errorf("%w: %v is not an asymmetric key's algorithm", ErrUnsupportedKey, alg)
	}
	// Table 11: the control reference template, AC, names the algorithm in
	// 80; elements of a card maker's follow, which the package does not look
	// into.
	template := append(tlv.Append(nil, 0x80, []byte{byte(alg)}), optionsOf(o).generation...)
	cmd := iso7816.Command{INS: wire.INSGenerateKeyPair, P2: byte(s), Data: tlv.Append(nil, 0xAC, template), Ne: iso7816.MaxNe}
	resp, err := c.ch.Send(ctx, cmd)
	if err != nil {
		return nil, errorf("generate a key in %v: %w", s, err)
	}
	obj, _, err := tlv.Decode(resp.Data)
	switch {
	case err != nil:
		return nil, errorf("generate a key in %v: the public key: %w", s, err)
	case obj.Tag != 0x7F49:
		return nil, errorf("generate a key in %v: a public key tagged %v, not 7F49", s, obj.Tag)
	}
	public, err := ParsePublicKey(alg, obj.Value)
	if err != nil {
		return nil, errorf("generate a key in %v: %w", s, err)
	}
	return c.KeyFor(s, public)
}

// ParsePublicKey reads a public key of algorithm alg from the data objects
// SP 800-73-5 part 2 table 12 encodes one in: an RSA key's modulus (81) and
// public exponent (82), or an ECC key's point (86). elements is those data
// objects, as GENERATE ASYMMETRIC KEY PAIR answers with them inside 7F49,
// without the 7F49. A key of an algorithm registered with
// [RegisterKeyAlgorithm] is read by its ParsePublicKey.
//
// A card maker's command that gives a public key encoded the same way, such
// as one that reads a slot's metadata, is read with it too.
func ParsePublicKey(alg Algorithm, elements []byte) (crypto.PublicKey, error) {
	public, err := parsePublicKey(alg, elements)
	if err != nil {
		return nil, errorf("the public key: %w", err)
	}
	return public, nil
}

func parsePublicKey(alg Algorithm, elements []byte) (crypto.PublicKey, error) {
	var w wire.PublicKeyTemplate
	if err := tlv.Unmarshal(elements, &w); err != nil {
		return nil, err
	}
	switch alg { //nolint:exhaustive // the asymmetric algorithms; the rest are not
	case RSA1024, RSA2048, RSA3072:
		if len(w.Modulus) == 0 || len(w.Exponent) == 0 {
			return nil, errors.New("an RSA key without its modulus (81) and exponent (82)")
		}
		e := new(big.Int).SetBytes(w.Exponent)
		if !e.IsInt64() || e.Int64() >= 1<<31 || e.Int64() < 3 {
			return nil, errorf("a public exponent of %v", e)
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(w.Modulus), E: int(e.Int64())}
		if got, _, err := algorithmOf(pub); err != nil || got != alg {
			return nil, errorf("an RSA key of %d bits for %v", pub.N.BitLen(), alg)
		}
		return pub, nil
	case ECCP256:
		return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), w.Point)
	case ECCP384:
		return ecdsa.ParseUncompressedPublicKey(elliptic.P384(), w.Point)
	}
	if a, ok := registeredFor(alg); ok {
		return a.ParsePublicKey(PublicKeyTemplate{Modulus: w.Modulus, Exponent: w.Exponent, Point: w.Point, Raw: elements})
	}
	return nil, errorf("%w: %v is not an asymmetric key's algorithm", ErrUnsupportedKey, alg)
}

// asymmetric reports whether alg is an asymmetric algorithm of SP 800-78-5
// table 9, or a registered one.
func asymmetric(alg Algorithm) bool {
	switch alg { //nolint:exhaustive // the asymmetric algorithms; the rest are not
	case RSA1024, RSA2048, RSA3072, ECCP256, ECCP384:
		return true
	}
	_, ok := registeredFor(alg)
	return ok
}
