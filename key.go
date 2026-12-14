package piv

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"fmt"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv/internal/wire"
)

// ErrUnsupportedKey is a public key of a kind or size SP 800-78-5 does not
// list for a PIV key: RSA of 1024, 2048 or 3072 bits, or ECC on P-256 or
// P-384; and of no algorithm registered with [RegisterKeyAlgorithm]. It
// matches [errors.ErrUnsupported].
var ErrUnsupportedKey = fmt.Errorf("a key SP 800-78-5 does not list: %w", errors.ErrUnsupported)

// ErrNotForSlot is an operation SP 800-73-5 part 2 §3.2.4 does not give a
// slot's key: signing is for the authentication and digital signature keys,
// 9A, 9C and 9E; RSA decryption and ECDH for the key management keys, 9D and
// the retired 82 to 95. A slot that is no key slot at all, holding neither
// key nor certificate, is one too.
var ErrNotForSlot = errors.New("the slot's key is not for this")

// Key is the private key in a slot, used through the card: it signs, decrypts
// or agrees a secret with GENERAL AUTHENTICATE. Like the [Card] it came from,
// it is good for the transaction the card was selected in.
type Key struct {
	card   *Card
	slot   Slot
	alg    Algorithm
	public crypto.PublicKey

	registered *KeyAlgorithm // the key's algorithm, where it is not SP 800-78-5's
}

// Key is the key in slot s, whose public key and algorithm are those of the
// slot's certificate. A slot without a certificate fails with
// [ErrNotFound]: use [Card.KeyFor] with a public key known from
// elsewhere, such as from generating the key.
func (c *Card) Key(ctx context.Context, s Slot) (*Key, error) {
	cert, err := c.Certificate(ctx, s)
	if err != nil {
		return nil, err
	}
	return c.KeyFor(s, cert.PublicKey)
}

// KeyFor is the key in slot s whose public key is public: an *rsa.PublicKey
// or an *ecdsa.PublicKey, or a key of an algorithm registered with
// [RegisterKeyAlgorithm]. SP 800-73 has no command that reads a key's public
// key or algorithm, so they come from the caller. The card is not asked
// whether the slot holds the key: an operation with it fails if not.
func (c *Card) KeyFor(s Slot, public crypto.PublicKey) (*Key, error) {
	if _, ok := s.CertificateObject(); !ok {
		return nil, errorf("%w: %v is not a key slot", ErrNotForSlot, s)
	}
	alg, registered, err := algorithmOf(public, c.keyAlgs...)
	if err != nil {
		return nil, err
	}
	return &Key{card: c, slot: s, alg: alg, public: public, registered: registered}, nil
}

// algorithmOf is the algorithm of SP 800-78-5 table 9 that public is a key
// of, or else a scoped or globally registered one.
func algorithmOf(public crypto.PublicKey, extra ...*KeyAlgorithm) (Algorithm, *KeyAlgorithm, error) {
	switch pub := public.(type) {
	case *rsa.PublicKey:
		if pub == nil || pub.N == nil {
			return 0, nil, errorf("%w: incomplete RSA key", ErrUnsupportedKey)
		}
		switch pub.N.BitLen() {
		case 1024:
			return RSA1024, nil, nil
		case 2048:
			return RSA2048, nil, nil
		case 3072:
			return RSA3072, nil, nil
		}
		if a, ok := findAlgorithmByKey(public, extra); ok {
			return a.ID, a, nil
		}
		return 0, nil, errorf("%w: RSA of %d bits", ErrUnsupportedKey, pub.N.BitLen())
	case *ecdsa.PublicKey:
		if pub == nil || pub.Curve == nil {
			return 0, nil, errorf("%w: incomplete ECC key", ErrUnsupportedKey)
		}
		switch pub.Curve {
		case elliptic.P256():
			return ECCP256, nil, nil
		case elliptic.P384():
			return ECCP384, nil, nil
		}
		if a, ok := findAlgorithmByKey(public, extra); ok {
			return a.ID, a, nil
		}
		return 0, nil, errorf("%w: ECC on %s", ErrUnsupportedKey, pub.Curve.Params().Name)
	}
	if a, ok := findAlgorithmByKey(public, extra); ok {
		return a.ID, a, nil
	}
	return 0, nil, errorf("%w: %T", ErrUnsupportedKey, public)
}

// Slot is the slot the key is in.
func (k *Key) Slot() Slot { return k.slot }

// Algorithm is the key's algorithm, as GENERAL AUTHENTICATE names it.
func (k *Key) Algorithm() Algorithm { return k.alg }

// Public is the key's public key: an *rsa.PublicKey or an *ecdsa.PublicKey,
// or a key of a registered algorithm.
func (k *Key) Public() crypto.PublicKey { return k.public }

// Challenge sends GENERAL AUTHENTICATE for the key, SP 800-73-5 part 2
// §3.2.4, challenge in its dynamic authentication template (81) and a
// response asked for (82), and returns the response: the card applying the
// private key to challenge, as Appendix A.4 and A.5.1 sign and decrypt with
// it. With the Card's [PINPrompt], a PIN the card wants first is asked for,
// verified, and the command sent again. [Key.Sign] and [Key.Decrypt] are built on it, and
// so is a registered [KeyAlgorithm].
func (k *Key) Challenge(ctx context.Context, challenge []byte) ([]byte, error) {
	return k.respond(ctx, wire.KeyTemplate{Challenge: challenge})
}

// Exponentiate sends GENERAL AUTHENTICATE for the key, point in its dynamic
// authentication template (85) and a response asked for (82), and returns
// the response: the card combining the private key with the other party's
// public key, as SP 800-73-5 part 2 Appendix A.5.2 agrees a secret with it.
// [Key.ECDH] is built on it.
func (k *Key) Exponentiate(ctx context.Context, point []byte) ([]byte, error) {
	return k.respond(ctx, wire.KeyTemplate{Exponentiation: point})
}

// Authenticate sends GENERAL AUTHENTICATE for the key with raw TLV elements
// inside the dynamic authentication template (7C) alongside an empty response
// request (82 00), and returns the response element (82). With the Card's
// [PINPrompt], a PIN the card wants first is asked for, verified, and the
// command sent again. Registered [KeyAlgorithm] extensions use this for
// vendor-specific dynamic authentication templates beyond tags 81 and 85.
func (k *Key) Authenticate(ctx context.Context, elements []byte) ([]byte, error) {
	inner := make([]byte, 0, 2+len(elements))
	inner = tlv.Append(inner, 0x82, nil)
	inner = append(inner, elements...)
	data := tlv.Append(nil, 0x7C, inner)
	defer clear(inner)
	defer clear(data)
	out, err := k.card.withPIN(ctx, func() ([]byte, error) {
		resp, err := k.card.ch.Send(ctx, iso7816.Command{
			INS:  wire.INSGeneralAuthenticate,
			P1:   byte(k.alg),
			P2:   byte(k.slot),
			Data: data,
			Ne:   iso7816.MaxNe,
		})
		if err != nil {
			return nil, err
		}
		var answer wire.Authentication[wire.AuthenticationTemplate]
		if err := tlv.Unmarshal(resp.Data, &answer); err != nil {
			clear(resp.Data)
			return nil, errorf("the card's answer: %w", err)
		}
		if answer.Template.Response == nil {
			return nil, errors.New("the card's answer holds no response (7C 82)")
		}
		return answer.Template.Response, nil
	})
	if err != nil {
		return nil, errorf("general authenticate with %v: %w", k.slot, err)
	}
	return out, nil
}

// respond sends GENERAL AUTHENTICATE for the key with request, asking for
// the response (82), and returns the response: the PIN the Card's PINPrompt
// gives verified first where the card wants one.
func (k *Key) respond(ctx context.Context, request wire.KeyTemplate) ([]byte, error) {
	request.Response = wire.Request
	out, err := k.card.withPIN(ctx, func() ([]byte, error) {
		answer, err := k.card.generalAuthenticate(ctx, k.alg, byte(k.slot), request)
		if err != nil {
			return nil, err
		}
		if answer.Response == nil {
			return nil, errors.New("the card's answer holds no response (7C 82)")
		}
		return answer.Response, nil
	})
	if err != nil {
		return nil, errorf("general authenticate with %v: %w", k.slot, err)
	}
	return out, nil
}
