package piv_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"sync"
	"testing"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
)

// This file is a package outside piv, a card maker's, that adds a key
// algorithm SP 800-78-5 does not list, Ed25519, under an identifier of the
// maker's own. It uses piv's exported API alone.

// algEd25519 is the maker's identifier for Ed25519; no standard's.
const algEd25519 piv.Algorithm = 0xF5

// registerEd25519 registers the algorithm, once for the tests, as the
// maker's package would when the program starts.
var registerEd25519 = sync.OnceFunc(func() {
	piv.RegisterKeyAlgorithm(piv.KeyAlgorithm{
		ID: algEd25519,
		Owns: func(public crypto.PublicKey) bool {
			_, ok := public.(ed25519.PublicKey)
			return ok
		},
		ParsePublicKey: func(t piv.PublicKeyTemplate) (crypto.PublicKey, error) {
			if len(t.Point) != ed25519.PublicKeySize {
				return nil, errors.New("an Ed25519 key of another size")
			}
			return ed25519.PublicKey(bytes.Clone(t.Point)), nil
		},
		// The card signs the message itself, as Ed25519 does, and the
		// signature is checked before it is returned.
		Sign: func(ctx context.Context, k *piv.Key, message []byte, opts crypto.SignerOpts) ([]byte, error) {
			if opts.HashFunc() != 0 {
				return nil, errors.New("Ed25519 signs a message: give crypto.Hash(0)")
			}
			sig, err := k.Challenge(ctx, message)
			if err != nil {
				return nil, err
			}
			if !ed25519.Verify(k.Public().(ed25519.PublicKey), message, sig) {
				return nil, errors.New("the card's signature does not verify")
			}
			return sig, nil
		},
	})
})

// makerCard is a card whose maker added the algorithm: GENERATE ASYMMETRIC
// KEY PAIR and GENERAL AUTHENTICATE for its identifier it answers itself,
// and every other command a pivtest.Card answers.
type makerCard struct {
	card *pivtest.Card

	mu   sync.Mutex
	keys map[byte]ed25519.PrivateKey // each slot's key of the maker's algorithm
	sent [][]byte                    // the data of each GENERATE ASYMMETRIC KEY PAIR
}

func newMakerCard() *makerCard {
	return &makerCard{card: pivtest.NewCard(), keys: map[byte]ed25519.PrivateKey{}}
}

func (m *makerCard) Transact(ctx context.Context, fn func(piv.Transmitter) error) error {
	return m.card.Transact(ctx, func(c *pivtest.Card) error { return fn(makerTransmitter{m, c}) })
}

type makerTransmitter struct {
	m    *makerCard
	card *pivtest.Card
}

func (t makerTransmitter) Transmit(ctx context.Context, command []byte) ([]byte, error) {
	cmd, err := iso7816.ParseCommand(command)
	if err != nil {
		return nil, err
	}
	t.m.mu.Lock()
	defer t.m.mu.Unlock()
	switch {
	case cmd.INS == piv.INSGenerateKeyPair:
		t.m.sent = append(t.m.sent, bytes.Clone(cmd.Data)) // the channel clears what it sent
		if answer, ok := t.m.generate(cmd); ok {
			return answer, nil
		}
	case cmd.INS == piv.INSGeneralAuthenticate && cmd.P1 == byte(algEd25519):
		return t.m.sign(cmd), nil
	}
	return t.card.Transmit(ctx, command)
}

// generate answers GENERATE ASYMMETRIC KEY PAIR for the maker's algorithm:
// the public key in 86.
func (m *makerCard) generate(cmd iso7816.Command) ([]byte, bool) {
	template, _ := tlv.Find(cmd.Data, 0xAC)
	mechanism, _ := tlv.Find(template, 0x80)
	if len(mechanism) != 1 || piv.Algorithm(mechanism[0]) != algEd25519 {
		return nil, false
	}
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	m.keys[cmd.P2] = private
	return append(tlv.Append(nil, 0x7F49, tlv.Append(nil, 0x86, public)), 0x90, 0x00), true
}

// sign answers GENERAL AUTHENTICATE with the challenge (81) signed.
func (m *makerCard) sign(cmd iso7816.Command) []byte {
	key, ok := m.keys[cmd.P2]
	if !ok {
		return []byte{0x6A, 0x80}
	}
	template, _ := tlv.Find(cmd.Data, 0x7C)
	challenge, _ := tlv.Find(template, 0x81)
	sig := ed25519.Sign(key, challenge)
	return append(tlv.Append(nil, 0x7C, tlv.Append(nil, 0x82, sig)), 0x90, 0x00)
}

// A key of the maker's algorithm is generated, and signs, both in one
// transaction and as a Signer for as long as the program runs.
func TestAnAlgorithmFromOutside(t *testing.T) {
	registerEd25519()
	ctx := t.Context()
	card := newMakerCard()
	public, err := piv.Do(ctx, card, func(c *piv.Card) (crypto.PublicKey, error) {
		if err := c.AuthenticateAdministrator(ctx, piv.AES128, pivtest.DefaultAdministrationKey); err != nil {
			return nil, err
		}
		key, err := c.GenerateKey(ctx, piv.SlotSignature, algEd25519)
		if err != nil {
			return nil, err
		}
		if _, err := key.SignMessage(ctx, []byte("in the transaction"), crypto.Hash(0)); err != nil {
			return nil, err
		}
		if _, err := key.Sign(ctx, make([]byte, 32), crypto.SHA256); err == nil {
			return nil, errors.New("an Ed25519 key signed a digest")
		}
		return key.Public(), nil
	})
	if err != nil {
		t.Fatal(err)
	}

	s, err := piv.NewSigner(ctx, card, piv.SlotSignature, public)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("a message, signed with the maker's algorithm")
	sig, err := crypto.SignMessage(s, rand.Reader, message, crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(public.(ed25519.PublicKey), message, sig) {
		t.Error("the signature does not verify")
	}
}

// A key of no algorithm SP 800-78-5 lists, or that is registered, is
// refused.
func TestAnUnregisteredAlgorithmsKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := selected(t, pivtest.NewCard())
	if _, err := c.KeyFor(piv.SlotSignature, key.Public()); !errors.Is(err, piv.ErrUnsupportedKey) {
		t.Errorf("KeyFor of a P-521 key = %v, want ErrUnsupportedKey", err)
	}
}

// Registering one of the standard's identifiers, or one registered already,
// panics, so that a program that uses two makers' packages finds out they
// clash when it starts.
func TestRegisteringAnIdentifierTakenPanics(t *testing.T) {
	registerEd25519()
	owns := func(crypto.PublicKey) bool { return false }
	parse := func(piv.PublicKeyTemplate) (crypto.PublicKey, error) { return nil, errors.New("none") }
	for _, tc := range []struct {
		name string
		a    piv.KeyAlgorithm
	}{
		{"one of SP 800-78-5's", piv.KeyAlgorithm{ID: piv.ECCP256, Owns: owns, ParsePublicKey: parse}},
		{"one registered already", piv.KeyAlgorithm{ID: algEd25519, Owns: owns, ParsePublicKey: parse}},
		{"one without Owns", piv.KeyAlgorithm{ID: 0xF7, ParsePublicKey: parse}},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("registering %s did not panic", tc.name)
				}
			}()
			piv.RegisterKeyAlgorithm(tc.a)
		}()
	}
}

// GenerateKey sends a card maker's elements in its template, after the
// algorithm, and looks into none of them.
func TestGenerationElements(t *testing.T) {
	ctx := t.Context()
	card := newMakerCard()
	policy := []byte{0xAA, 0x01, 0x02, 0xAB, 0x01, 0x01} // a maker's elements: here, policies for the key
	_, err := piv.Do(ctx, card, func(c *piv.Card) (*piv.Key, error) {
		if err := c.AuthenticateAdministrator(ctx, piv.AES128, pivtest.DefaultAdministrationKey); err != nil {
			return nil, err
		}
		return c.GenerateKeyWithElements(ctx, piv.SlotAuthentication, piv.ECCP256, policy)
	})
	if err != nil {
		t.Fatal(err)
	}
	want := tlv.Append(nil, 0xAC, append([]byte{0x80, 0x01, byte(piv.ECCP256)}, policy...))
	if len(card.sent) != 1 || !bytes.Equal(card.sent[0], want) {
		t.Errorf("GENERATE ASYMMETRIC KEY PAIR's data: % X, want % X", card.sent, want)
	}
}

// ParsePublicKey reads table 12's encoding for SP 800-78-5's algorithms, and
// hands a registered one's to its registration, as a card maker's package
// reading a key from a command of its own would have it.
func TestParsePublicKey(t *testing.T) {
	registerEd25519()
	rsaKey := rsaKeys()[2048]
	elements := tlv.Append(tlv.Append(nil, 0x81, rsaKey.N.Bytes()), 0x82, []byte{0x01, 0x00, 0x01})
	if got, err := piv.ParsePublicKey(piv.RSA2048, elements); err != nil || !rsaKey.PublicKey.Equal(got) {
		t.Errorf("RSA 2048: %v, %v", got, err)
	}
	if _, err := piv.ParsePublicKey(piv.RSA3072, elements); err == nil {
		t.Error("an RSA 2048 key read as RSA 3072")
	}

	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	got, err := piv.ParsePublicKey(algEd25519, tlv.Append(nil, 0x86, public))
	if err != nil || !public.Equal(got) {
		t.Errorf("the registered algorithm's: %v, %v", got, err)
	}

	if _, err := piv.ParsePublicKey(piv.AES128, elements); !errors.Is(err, piv.ErrUnsupportedKey) {
		t.Errorf("an algorithm of no public key: %v, want ErrUnsupportedKey", err)
	}
}

type scopedEd25519Key []byte

func scopedEd25519Alg(id piv.Algorithm) piv.KeyAlgorithm {
	return piv.KeyAlgorithm{
		ID:   id,
		Owns: func(public crypto.PublicKey) bool { _, ok := public.(scopedEd25519Key); return ok },
		ParsePublicKey: func(t piv.PublicKeyTemplate) (crypto.PublicKey, error) {
			if len(t.Point) != ed25519.PublicKeySize {
				return nil, errors.New("wrong size")
			}
			return scopedEd25519Key(bytes.Clone(t.Point)), nil
		},
		Sign: func(ctx context.Context, k *piv.Key, msg []byte, _ crypto.SignerOpts) ([]byte, error) {
			sig, err := k.Challenge(ctx, msg)
			if err != nil {
				return nil, err
			}
			if !ed25519.Verify(ed25519.PublicKey(k.Public().(scopedEd25519Key)), msg, sig) {
				return nil, errors.New("signature does not verify")
			}
			return sig, nil
		},
	}
}

func TestWithKeyAlgorithm(t *testing.T) {
	ctx := t.Context()
	card := newMakerCard()
	alg := scopedEd25519Alg(algEd25519)

	pub, err := piv.Do(ctx, card, func(c *piv.Card) (crypto.PublicKey, error) {
		if err := c.AuthenticateAdministrator(ctx, piv.AES128, pivtest.DefaultAdministrationKey); err != nil {
			return nil, err
		}
		k, err := c.GenerateKey(ctx, piv.SlotSignature, algEd25519)
		if err != nil {
			return nil, err
		}
		if _, ok := k.Public().(scopedEd25519Key); !ok {
			return nil, errors.New("scoped algorithm did not take precedence")
		}
		return k.Public(), nil
	}, piv.WithKeyAlgorithm(alg))
	if err != nil {
		t.Fatal(err)
	}

	s, err := piv.NewSigner(ctx, card, piv.SlotSignature, pub, piv.WithKeyAlgorithm(alg))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	msg := []byte("signed with a scoped algorithm")
	sig, err := s.SignMessageContext(ctx, msg, crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(ed25519.PublicKey(pub.(scopedEd25519Key)), msg, sig) {
		t.Error("scoped signature did not verify")
	}

	// Without WithKeyAlgorithm, the scoped key type is unknown.
	if _, err := piv.NewSigner(ctx, card, piv.SlotSignature, pub); !errors.Is(err, piv.ErrUnsupportedKey) {
		t.Errorf("NewSigner without scoped alg = %v, want ErrUnsupportedKey", err)
	}
}

func TestScopedKeyAlgorithmValidation(t *testing.T) {
	ctx := t.Context()
	card := pivtest.NewCard()
	alg := scopedEd25519Alg(0xF6)

	if _, err := piv.Do(ctx, card, func(*piv.Card) (struct{}, error) { return struct{}{}, nil },
		piv.WithKeyAlgorithm(piv.KeyAlgorithm{ID: piv.ECCP256, Owns: alg.Owns, ParsePublicKey: alg.ParsePublicKey}),
	); err == nil {
		t.Error("WithKeyAlgorithm accepted standard algorithm")
	}
	if _, err := piv.Do(ctx, card, func(*piv.Card) (struct{}, error) { return struct{}{}, nil },
		piv.WithKeyAlgorithm(alg), piv.WithKeyAlgorithm(alg),
	); err == nil {
		t.Error("WithKeyAlgorithm accepted duplicate algorithm")
	}

	c := selected(t, card)
	if err := c.AddKeyAlgorithm(piv.KeyAlgorithm{ID: 0xF6}); err == nil {
		t.Error("AddKeyAlgorithm accepted nil callbacks")
	}
	if err := c.AddKeyAlgorithm(alg); err != nil {
		t.Fatalf("AddKeyAlgorithm: %v", err)
	}
	if err := c.AddKeyAlgorithm(alg); err == nil {
		t.Error("AddKeyAlgorithm accepted duplicate ID")
	}
	k, err := c.KeyFor(piv.SlotSignature, scopedEd25519Key(make([]byte, ed25519.PublicKeySize)))
	if err != nil || k.Algorithm() != 0xF6 {
		t.Errorf("KeyFor scoped = %v, %v", k, err)
	}
	rawPub := tlv.Append(nil, 0x86, make([]byte, ed25519.PublicKeySize))
	if parsed, err := c.ParsePublicKey(0xF6, rawPub); err != nil {
		t.Errorf("Card.ParsePublicKey scoped = %v", err)
	} else if _, ok := parsed.(scopedEd25519Key); !ok {
		t.Errorf("Card.ParsePublicKey type = %T", parsed)
	}
}
