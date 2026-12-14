package piv

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"math/big"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv/internal/sm"
	"github.com/smartcard-go/piv/internal/wire"
)

// GenerateKey generates a key pair of algorithm alg in slot s with GENERATE
// ASYMMETRIC KEY PAIR, as SP 800-73-5 part 2 §3.3.2 has it, replacing any key
// the slot held, and returns the new key, its public key as the card answered.
// alg is one of [RSA1024], [RSA2048], [RSA3072], [ECCP256] and [ECCP384], or
// one registered with [RegisterKeyAlgorithm].
//
// The card wants the administrator authenticated, with
// [Card.AuthenticateAdministrator]. The slot's certificate is left as it was:
// put a new one with [Card.PutCertificate].
func (c *Card) GenerateKey(ctx context.Context, s Slot, alg Algorithm) (*Key, error) {
	return c.GenerateKeyWithElements(ctx, s, alg, nil)
}

// GenerateKeyWithElements is [Card.GenerateKey], elements of a card maker's,
// BER-TLV encoded, added to the control reference template (AC) after the
// algorithm: such as a policy for the new key, which SP 800-73-5 does not
// define and the package does not look into.
func (c *Card) GenerateKeyWithElements(ctx context.Context, s Slot, alg Algorithm, elements []byte) (*Key, error) {
	if !s.Generation() {
		return nil, errorf("%w: a key is generated in 9A, 9C, 9D or 9E, not %v", ErrNotForSlot, s)
	}
	if !asymmetric(alg, c.keyAlgs...) {
		return nil, errorf("%w: %v is not an asymmetric key's algorithm", ErrUnsupportedKey, alg)
	}
	elements, err := c.generateKeyPair(ctx, byte(s), alg, elements)
	if err != nil {
		return nil, errorf("generate a key in %v: %w", s, err)
	}
	public, err := parsePublicKey(alg, elements, c.keyAlgs...)
	if err != nil {
		return nil, errorf("generate a key in %v: the public key: %w", s, err)
	}
	return c.KeyFor(s, public)
}

// GenerateSecureMessagingKey generates the card's secure messaging key, 04,
// for cipher suite alg, [CipherSuite2] or [CipherSuite7], with GENERATE
// ASYMMETRIC KEY PAIR, part 2 §3.3.2, and returns its public key. The card
// wants the administrator authenticated. The CVC that vouches for the key
// is the issuer's to make, with [NewCVC], and to put on the card, which
// SP 800-73-5 leaves to the card's maker.
func (c *Card) GenerateSecureMessagingKey(ctx context.Context, alg Algorithm) (*ecdh.PublicKey, error) {
	suite, ok := sm.SuiteOf(byte(alg))
	if !ok {
		return nil, errorf("%w: %v is not a cipher suite", ErrUnsupportedKey, alg)
	}
	elements, err := c.generateKeyPair(ctx, wire.SecureMessagingKey, alg, nil)
	if err != nil {
		return nil, errorf("generate the secure messaging key: %w", err)
	}
	var t wire.PublicKeyTemplate
	if err := tlv.Unmarshal(elements, &t); err != nil {
		return nil, errorf("generate the secure messaging key: the public key: %w", err)
	}
	pub, err := suite.Curve.NewPublicKey(t.Point)
	if err != nil {
		return nil, errorf("generate the secure messaging key: the public key: %w", err)
	}
	return pub, nil
}

// generateKeyPair sends GENERATE ASYMMETRIC KEY PAIR, part 2 §3.3.2, for the
// key ref, and returns the public key's elements, table 12, without their
// 7F49. The control reference template, table 11, names alg; extra, a card
// maker's elements, follow it there, and the package does not look into
// them.
func (c *Card) generateKeyPair(ctx context.Context, ref byte, alg Algorithm, extra []byte) ([]byte, error) {
	template, err := tlv.Marshal(wire.ControlReferenceTemplate{Mechanism: wire.AlgorithmID(alg)})
	if err != nil {
		return nil, err
	}
	data := tlv.Append(nil, wire.TagControlReferenceTemplate, append(template, extra...))
	resp, err := c.ch.Send(ctx, iso7816.Command{INS: wire.INSGenerateKeyPair, P2: ref, Data: data, Ne: iso7816.MaxNe})
	if err != nil {
		return nil, err
	}
	obj, _, err := tlv.Decode(resp.Data)
	switch {
	case err != nil:
		return nil, errorf("the public key: %w", err)
	case obj.Tag != wire.TagPublicKey:
		return nil, errorf("a public key tagged %v, not 7F49", obj.Tag)
	}
	return obj.Value, nil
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

// ParsePublicKey is [ParsePublicKey], also checking custom key algorithms
// attached to c via [WithKeyAlgorithm] or [Card.AddKeyAlgorithm].
func (c *Card) ParsePublicKey(alg Algorithm, elements []byte) (crypto.PublicKey, error) {
	public, err := parsePublicKey(alg, elements, c.keyAlgs...)
	if err != nil {
		return nil, errorf("the public key: %w", err)
	}
	return public, nil
}

func parsePublicKey(alg Algorithm, elements []byte, extra ...*KeyAlgorithm) (crypto.PublicKey, error) {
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
	if a, ok := findAlgorithmByID(alg, extra); ok {
		return a.ParsePublicKey(PublicKeyTemplate{Modulus: w.Modulus, Exponent: w.Exponent, Point: w.Point, Raw: elements})
	}
	return nil, errorf("%w: %v is not an asymmetric key's algorithm", ErrUnsupportedKey, alg)
}

// asymmetric reports whether alg is an asymmetric algorithm of SP 800-78-5
// table 9, or a scoped or globally registered one.
func asymmetric(alg Algorithm, extra ...*KeyAlgorithm) bool {
	switch alg { //nolint:exhaustive // the asymmetric algorithms; the rest are not
	case RSA1024, RSA2048, RSA3072, ECCP256, ECCP384:
		return true
	}
	_, ok := findAlgorithmByID(alg, extra)
	return ok
}
