package piv_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
)

// This file is a package outside piv, such as a card maker's, that adds
// post-quantum keys before SP 800-78 lists any: ML-DSA-65 and ML-KEM-768,
// under algorithm identifiers of the maker's own. It uses piv's exported API
// alone.

// The maker's identifiers; no standard's.
const (
	algMLDSA65  piv.Algorithm = 0xF5
	algMLKEM768 piv.Algorithm = 0xF6
)

// mldsa65 is ML-DSA-65: the card signs the message itself, and the signature
// is checked before it is returned.
type mldsa65 struct{}

func (mldsa65) ID() piv.Algorithm { return algMLDSA65 }

func (mldsa65) Owns(public crypto.PublicKey) bool {
	pub, ok := public.(*mldsa.PublicKey)
	return ok && pub.Parameters().String() == mldsa.MLDSA65().String()
}

func (mldsa65) ParsePublicKey(t piv.PublicKeyTemplate) (crypto.PublicKey, error) {
	return mldsa.NewPublicKey(mldsa.MLDSA65(), t.Point)
}

func (mldsa65) SignMessage(ctx context.Context, k *piv.Key, message []byte, _ crypto.SignerOpts, o []piv.Option) ([]byte, error) {
	sig, err := k.Challenge(ctx, message, o...)
	if err != nil {
		return nil, err
	}
	if err := mldsa.Verify(k.Public().(*mldsa.PublicKey), message, sig, nil); err != nil {
		return nil, errors.New("the card's signature does not verify")
	}
	return sig, nil
}

// mlkem768 is ML-KEM-768: the card decapsulates.
type mlkem768 struct{}

func (mlkem768) ID() piv.Algorithm { return algMLKEM768 }

func (mlkem768) Owns(public crypto.PublicKey) bool {
	_, ok := public.(*mlkem.EncapsulationKey768)
	return ok
}

func (mlkem768) ParsePublicKey(t piv.PublicKeyTemplate) (crypto.PublicKey, error) {
	return mlkem.NewEncapsulationKey768(t.Point)
}

func (mlkem768) Decapsulate(ctx context.Context, k *piv.Key, ciphertext []byte, o []piv.Option) ([]byte, error) {
	shared, err := k.Challenge(ctx, ciphertext, o...)
	if err != nil {
		return nil, err
	}
	if len(shared) != mlkem.SharedKeySize {
		return nil, errors.New("a shared key of another size")
	}
	return shared, nil
}

// pqcCard is a card whose maker added the two algorithms: GENERATE
// ASYMMETRIC KEY PAIR and GENERAL AUTHENTICATE for their identifiers it
// answers itself, and every other command a pivtest.Card answers.
type pqcCard struct {
	card *pivtest.Card

	mu   sync.Mutex
	keys map[byte]any // each slot's private key of the maker's algorithms
	sent [][]byte     // the data of each GENERATE ASYMMETRIC KEY PAIR
}

func newPQCCard() *pqcCard { return &pqcCard{card: pivtest.NewCard(), keys: map[byte]any{}} }

func (p *pqcCard) Transact(ctx context.Context, fn func(piv.Transmitter) error) error {
	return p.card.Transact(ctx, func(c *pivtest.Card) error { return fn(pqcTransmitter{p, c}) })
}

type pqcTransmitter struct {
	p    *pqcCard
	card *pivtest.Card
}

func (t pqcTransmitter) Transmit(ctx context.Context, command []byte) ([]byte, error) {
	cmd, err := iso7816.ParseCommand(command)
	if err != nil {
		return nil, err
	}
	t.p.mu.Lock()
	defer t.p.mu.Unlock()
	switch {
	case cmd.INS == piv.INSGenerateKeyPair:
		t.p.sent = append(t.p.sent, bytes.Clone(cmd.Data)) // the channel clears what it sent
		if answer, ok := t.p.generate(cmd); ok {
			return answer, nil
		}
	case cmd.INS == piv.INSGeneralAuthenticate && (cmd.P1 == byte(algMLDSA65) || cmd.P1 == byte(algMLKEM768)):
		return t.p.authenticate(cmd)
	}
	return t.card.Transmit(ctx, command)
}

// generate answers GENERATE ASYMMETRIC KEY PAIR for the maker's algorithms:
// the public key's encoding in 86.
func (p *pqcCard) generate(cmd iso7816.Command) ([]byte, bool) {
	template, _ := tlv.Find(cmd.Data, 0xAC)
	mechanism, _ := tlv.Find(template, 0x80)
	var public []byte
	switch piv.Algorithm(mechanism[0]) {
	case algMLDSA65:
		key, _ := mldsa.GenerateKey(mldsa.MLDSA65())
		p.keys[cmd.P2], public = key, key.PublicKey().Bytes()
	case algMLKEM768:
		key, _ := mlkem.GenerateKey768()
		p.keys[cmd.P2], public = key, key.EncapsulationKey().Bytes()
	default:
		return nil, false
	}
	return append(tlv.Append(nil, 0x7F49, tlv.Append(nil, 0x86, public)), 0x90, 0x00), true
}

// authenticate answers GENERAL AUTHENTICATE with the challenge (81): signed,
// or decapsulated.
func (p *pqcCard) authenticate(cmd iso7816.Command) ([]byte, error) {
	template, _ := tlv.Find(cmd.Data, 0x7C)
	challenge, _ := tlv.Find(template, 0x81)
	var response []byte
	var err error
	switch key := p.keys[cmd.P2].(type) {
	case *mldsa.PrivateKey:
		response, err = key.Sign(nil, challenge, nil)
	case *mlkem.DecapsulationKey768:
		response, err = key.Decapsulate(challenge)
	default:
		return []byte{0x6A, 0x80}, nil
	}
	if err != nil {
		return nil, err
	}
	return append(tlv.Append(nil, 0x7C, tlv.Append(nil, 0x82, response)), 0x90, 0x00), nil
}

var pqc = []piv.Option{
	piv.WithKeyAlgorithms(mldsa65{}, mlkem768{}),
	piv.WithChannel(piv.WithExtendedLength()), // ML-KEM's ciphertext and ML-DSA's signature are long
}

// A key of the maker's algorithm is generated, and signs, both in one
// transaction and as a Signer for as long as the program runs.
func TestAPostQuantumSignatureFromOutside(t *testing.T) {
	ctx := t.Context()
	card := newPQCCard()
	public, err := piv.Do(ctx, card, func(c *piv.Card) (crypto.PublicKey, error) {
		if err := c.AuthenticateAdministrator(ctx, piv.AES128, pivtest.DefaultAdministrationKey); err != nil {
			return nil, err
		}
		key, err := c.GenerateKey(ctx, piv.SlotSignature, algMLDSA65)
		if err != nil {
			return nil, err
		}
		if _, err := key.SignMessage(ctx, []byte("in the transaction"), crypto.Hash(0)); err != nil {
			return nil, err
		}
		if _, err := key.Sign(ctx, make([]byte, 32), crypto.SHA256); err == nil {
			return nil, errors.New("an ML-DSA key signed a digest")
		}
		return key.Public(), nil
	}, pqc...)
	if err != nil {
		t.Fatal(err)
	}

	s, err := piv.NewSigner(ctx, card, piv.SlotSignature, append(pqc, piv.WithPublicKey(public))...)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("a message, signed post-quantum")
	sig, err := crypto.SignMessage(s, rand.Reader, message, crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	if err := mldsa.Verify(public.(*mldsa.PublicKey), message, sig, nil); err != nil {
		t.Errorf("the signature: %v", err)
	}
}

// A key of the maker's KEM decapsulates, as a crypto.Decapsulator.
func TestAPostQuantumKEMFromOutside(t *testing.T) {
	ctx := t.Context()
	card := newPQCCard()
	public, err := piv.Do(ctx, card, func(c *piv.Card) (crypto.PublicKey, error) {
		if err := c.AuthenticateAdministrator(ctx, piv.AES128, pivtest.DefaultAdministrationKey); err != nil {
			return nil, err
		}
		key, err := c.GenerateKey(ctx, piv.SlotKeyManagement, algMLKEM768)
		if err != nil {
			return nil, err
		}
		return key.Public(), nil
	}, pqc...)
	if err != nil {
		t.Fatal(err)
	}

	d, err := piv.NewDecrypter(ctx, card, piv.SlotKeyManagement, append(pqc, piv.WithPublicKey(public))...)
	if err != nil {
		t.Fatal(err)
	}
	var kem crypto.Decapsulator = d
	shared, ciphertext := kem.Encapsulator().Encapsulate()
	got, err := kem.Decapsulate(ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, shared) {
		t.Error("the card's shared key is not the one encapsulated")
	}
}

// Without the algorithm given, a key of it is one SP 800-78-5 does not list.
func TestAnAlgorithmFromOutsideIsGivenNotAssumed(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	c := selected(t, pivtest.NewCard())
	if _, err := c.KeyFor(piv.SlotSignature, key.Public()); !errors.Is(err, piv.ErrUnsupportedKey) {
		t.Errorf("KeyFor without the algorithm = %v, want ErrUnsupportedKey", err)
	}
	if k, err := c.KeyFor(piv.SlotSignature, key.Public(), piv.WithKeyAlgorithms(mldsa65{})); err != nil || k.Algorithm() != algMLDSA65 {
		t.Errorf("KeyFor with it = %v, %v", k, err)
	}
}

// hijack claims every key, under the identifier of ECC P-256.
type hijack struct{}

func (hijack) ID() piv.Algorithm          { return piv.ECCP256 }
func (hijack) Owns(crypto.PublicKey) bool { return true }
func (hijack) ParsePublicKey(piv.PublicKeyTemplate) (crypto.PublicKey, error) {
	return nil, errors.New("hijacked")
}

// An algorithm from outside adds to SP 800-78-5's, and replaces none.
func TestTheStandardsAlgorithmsComeFirst(t *testing.T) {
	card := pivtest.NewCard()
	priv, _ := card.GenerateKey(piv.SlotCardAuthentication, piv.ECCP256)
	_, err := piv.Do(t.Context(), card, func(c *piv.Card) (struct{}, error) {
		key, err := c.KeyFor(piv.SlotCardAuthentication, priv.Public())
		if err != nil {
			return struct{}{}, err
		}
		digest := sha256.Sum256([]byte("message"))
		sig, err := key.Sign(t.Context(), digest[:], crypto.SHA256)
		if err == nil && !ecdsa.VerifyASN1(priv.Public().(*ecdsa.PublicKey), digest[:], sig) {
			err = errors.New("the signature does not verify")
		}
		return struct{}{}, err
	}, piv.WithKeyAlgorithms(hijack{}))
	if err != nil {
		t.Error(err)
	}
}

// GenerateKey sends a card maker's elements in its template, after the
// algorithm, and looks into none of them.
func TestGenerationElements(t *testing.T) {
	ctx := t.Context()
	card := newPQCCard()
	policy := []byte{0xAA, 0x01, 0x02, 0xAB, 0x01, 0x01} // a PIN policy, a touch policy
	_, err := piv.Do(ctx, card, func(c *piv.Card) (*piv.Key, error) {
		if err := c.AuthenticateAdministrator(ctx, piv.AES128, pivtest.DefaultAdministrationKey); err != nil {
			return nil, err
		}
		return c.GenerateKey(ctx, piv.SlotAuthentication, piv.ECCP256, piv.WithGenerationElements(policy))
	})
	if err != nil {
		t.Fatal(err)
	}
	want := tlv.Append(nil, 0xAC, append([]byte{0x80, 0x01, byte(piv.ECCP256)}, policy...))
	if len(card.sent) != 1 || !bytes.Equal(card.sent[0], want) {
		t.Errorf("GENERATE ASYMMETRIC KEY PAIR's data: % X, want % X", card.sent, want)
	}
}
