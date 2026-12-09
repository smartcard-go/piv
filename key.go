package piv

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"errors"
	"fmt"
	"io"

	"github.com/smartcard-go/piv/internal/wire"
)

// ErrUnsupportedKey is a public key of a kind or size SP 800-78-5 does not
// list for a PIV key: RSA of 1024, 2048 or 3072 bits, or ECC on P-256 or
// P-384. It matches [errors.ErrUnsupported].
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
	card      *Card
	slot      Slot
	algorithm KeyAlgorithm
	public    crypto.PublicKey
}

// Key is the key in slot s, whose public key and algorithm are those of the
// slot's certificate. A slot without a certificate fails with
// [ErrNotFound]: use [Card.KeyFor] with a public key known from
// elsewhere, such as from generating the key. The option is
// [WithKeyAlgorithms].
func (c *Card) Key(ctx context.Context, s Slot, o ...Option) (*Key, error) {
	cert, err := c.Certificate(ctx, s)
	if err != nil {
		return nil, err
	}
	return c.KeyFor(s, cert.PublicKey, o...)
}

// KeyFor is the key in slot s whose public key is public: an *rsa.PublicKey
// or an *ecdsa.PublicKey, or a key of an algorithm [WithKeyAlgorithms] gives.
// SP 800-73 has no command that reads a key's public key or algorithm, so
// they come from the caller. The card is not asked whether the slot holds the
// key: an operation with it fails if not.
func (c *Card) KeyFor(s Slot, public crypto.PublicKey, o ...Option) (*Key, error) {
	if _, ok := s.CertificateObject(); !ok {
		return nil, errorf("%w: %v is not a key slot", ErrNotForSlot, s)
	}
	a, err := keyAlgorithmOf(public, c.keyAlgorithms(o))
	if err != nil {
		return nil, err
	}
	return &Key{card: c, slot: s, algorithm: a, public: public}, nil
}

// keyAlgorithms are the algorithms from outside the package the Card was
// given, and those o gives.
func (c *Card) keyAlgorithms(o []Option) []KeyAlgorithm {
	return append(optionsOf(o).algorithms, c.algorithms...)
}

// Challenge sends GENERAL AUTHENTICATE for the key, challenge in its
// dynamic authentication template (81) and a response asked for (82), and
// returns the response: the card applying the private key to challenge, as
// SP 800-73-5 part 2 Appendix A.4 and A.5.1 sign and decrypt with it. With
// [WithPIN], a PIN the card wants first is asked for, verified, and the
// command sent again.
//
// [Key.Sign] and [Key.Decrypt] are built on it; an algorithm from outside
// the package, a [KeyAlgorithm], builds its own operations on it too.
func (k *Key) Challenge(ctx context.Context, challenge []byte, o ...Option) ([]byte, error) {
	return k.generalAuthenticate(ctx, wire.KeyTemplate{Challenge: challenge}, o)
}

// Exponentiate sends GENERAL AUTHENTICATE for the key, point in its dynamic
// authentication template (85) and a response asked for (82), and returns
// the response: the card combining the private key with the other party's
// public key, as SP 800-73-5 part 2 Appendix A.5.2 agrees a secret with it.
// [Key.ECDH] is built on it; [WithPIN] applies as it does to
// [Key.Challenge].
func (k *Key) Exponentiate(ctx context.Context, point []byte, o ...Option) ([]byte, error) {
	return k.generalAuthenticate(ctx, wire.KeyTemplate{Exponentiation: point}, o)
}

func (k *Key) generalAuthenticate(ctx context.Context, request wire.KeyTemplate, o []Option) ([]byte, error) {
	out, err := k.card.withPIN(ctx, o, func() ([]byte, error) {
		return k.card.response(ctx, k.algorithm.ID(), byte(k.slot), request)
	})
	if err != nil {
		return nil, errorf("general authenticate with %v: %w", k.slot, err)
	}
	return out, nil
}

// Slot is the slot the key is in.
func (k *Key) Slot() Slot { return k.slot }

// Algorithm is the key's algorithm, as GENERAL AUTHENTICATE names it.
func (k *Key) Algorithm() Algorithm { return k.algorithm.ID() }

// Public is the key's public key: an *rsa.PublicKey or an *ecdsa.PublicKey,
// or a key of an algorithm from outside the package.
func (k *Key) Public() crypto.PublicKey { return k.public }

// Sign signs digest, the hash of a message made off the card as opts says, as
// SP 800-73-5 part 2 Appendix A.4 has it:
//
//   - ECDSA: the card signs the digest, fitted to the curve's size as ECDSA
//     does, and the signature is ASN.1 DER, as [ecdsa.SignASN1] makes it.
//   - RSA: the digest is padded here, as PKCS #1 v1.5 or, with
//     [*rsa.PSSOptions], PSS, and the card applies the private key. A PSS
//     salt is at most the hash's size, as FIPS 186-5 has it:
//     [rsa.PSSSaltLengthAuto] is the hash's size.
//
// The signature is checked against the key's public key before it is
// returned, so a slot whose key is not the one its certificate names fails
// rather than signing wrongly. A key the card wants a PIN for fails with
// [ErrSecurityNotSatisfied], unless [WithPIN] gives it.
func (k *Key) Sign(ctx context.Context, digest []byte, opts crypto.SignerOpts, o ...Option) ([]byte, error) {
	if !k.slot.Signing() {
		return nil, errorf("%w: %v signs nothing", ErrNotForSlot, k.slot)
	}
	if opts == nil {
		return nil, errorf("sign: no options; give the hash, such as crypto.SHA256")
	}
	if h := opts.HashFunc(); h != 0 && len(digest) != h.Size() {
		return nil, errorf("sign: a digest of %d bytes, not the %d of %v", len(digest), h.Size(), h)
	}
	a, ok := k.algorithm.(KeySigner)
	if !ok {
		if _, ok := k.algorithm.(KeyMessageSigner); ok {
			return nil, errorf("sign with %v: %v keys sign a message, not a digest: SignMessage signs one", k.slot, k.algorithm.ID())
		}
		return nil, errorf("sign with %v: %v keys do not sign%s", k.slot, k.algorithm.ID(), instead(k.algorithm))
	}
	sig, err := a.Sign(ctx, k, digest, opts, o)
	if err != nil {
		return nil, errorf("sign with %v: %w", k.slot, err)
	}
	return sig, nil
}

// SignMessage signs message. A key whose algorithm signs messages, a
// [KeyMessageSigner] such as ML-DSA's, signs it as its algorithm has it;
// any other hashes it with opts' hash, which it then wants, and signs the
// digest as [Key.Sign] does.
func (k *Key) SignMessage(ctx context.Context, message []byte, opts crypto.SignerOpts, o ...Option) ([]byte, error) {
	if !k.slot.Signing() {
		return nil, errorf("%w: %v signs nothing", ErrNotForSlot, k.slot)
	}
	if a, ok := k.algorithm.(KeyMessageSigner); ok {
		sig, err := a.SignMessage(ctx, k, message, opts, o)
		if err != nil {
			return nil, errorf("sign with %v: %w", k.slot, err)
		}
		return sig, nil
	}
	if opts == nil || opts.HashFunc() == 0 {
		return nil, errorf("sign a message: no hash; give one, such as crypto.SHA256")
	}
	h := opts.HashFunc()
	if !h.Available() {
		return nil, errorf("sign a message: %v is not linked into the binary", h)
	}
	hh := h.New()
	hh.Write(message)
	return k.Sign(ctx, hh.Sum(nil), opts, o...)
}

// Signer is the key as a [crypto.MessageSigner], for code that takes a
// [crypto.Signer], such as crypto/tls and crypto/x509, or a message to hash
// and sign, as [crypto.SignMessage] does: its Sign calls [Key.Sign] with ctx
// and o, and its SignMessage [Key.SignMessage]. The random source it is
// given is not used; PSS salts come from crypto/rand.
func (k *Key) Signer(ctx context.Context, o ...Option) crypto.MessageSigner {
	return signer{key: k, ctx: ctx, opts: o}
}

type signer struct {
	key  *Key
	ctx  context.Context //nolint:containedctx // a crypto.Signer's Sign takes none, so the view carries it
	opts []Option
}

func (s signer) Public() crypto.PublicKey { return s.key.public }

func (s signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.key.Sign(s.ctx, digest, opts, s.opts...)
}

func (s signer) SignMessage(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.key.SignMessage(s.ctx, message, opts, s.opts...)
}

// Decrypt decrypts ciphertext with an RSA key management key, as SP 800-73-5
// part 2 Appendix A.5.1 has it: the card applies the private key, and the
// padding is taken off here in constant time. opts is nil or
// [*rsa.PKCS1v15DecryptOptions] for PKCS #1 v1.5, or [*rsa.OAEPOptions] for
// OAEP.
//
// Every padding failure is [rsa.ErrDecryption], whatever went wrong. With
// PKCS1v15DecryptOptions.SessionKeyLen set, a padding failure is not an error
// at all but a random key of that length, as [rsa.DecryptPKCS1v15SessionKey]
// recommends against Bleichenbacher's attack.
func (k *Key) Decrypt(ctx context.Context, ciphertext []byte, opts crypto.DecrypterOpts, o ...Option) ([]byte, error) {
	if !k.slot.KeyEstablishment() {
		return nil, errorf("%w: %v decrypts nothing", ErrNotForSlot, k.slot)
	}
	a, ok := k.algorithm.(KeyDecrypter)
	if !ok {
		return nil, errorf("decrypt with %v: %v keys do not decrypt%s", k.slot, k.algorithm.ID(), instead(k.algorithm))
	}
	pt, err := a.Decrypt(ctx, k, ciphertext, opts, o)
	if err != nil {
		return nil, errorf("decrypt with %v: %w", k.slot, err)
	}
	return pt, nil
}

// Decrypter is the key as a [crypto.Decrypter], for code that takes one: its
// Decrypt calls [Key.Decrypt] with ctx and o.
func (k *Key) Decrypter(ctx context.Context, o ...Option) crypto.Decrypter {
	return decrypter{key: k, ctx: ctx, opts: o}
}

type decrypter struct {
	key  *Key
	ctx  context.Context //nolint:containedctx // a crypto.Decrypter's Decrypt takes none, so the view carries it
	opts []Option
}

func (d decrypter) Public() crypto.PublicKey { return d.key.public }

func (d decrypter) Decrypt(_ io.Reader, ciphertext []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	return d.key.Decrypt(d.ctx, ciphertext, opts, d.opts...)
}

// ECDH is the shared secret Z of the key and peer, a public key on the key's
// curve, as SP 800-73-5 part 2 Appendix A.5.2 has it: the card computes the
// ECC CDH primitive of SP 800-56A §5.7.1.2 with its private key. What a key
// agreement scheme derives from Z is the caller's; Z is theirs to clear.
func (k *Key) ECDH(ctx context.Context, peer *ecdh.PublicKey, o ...Option) ([]byte, error) {
	if !k.slot.KeyEstablishment() {
		return nil, errorf("%w: exponentiation is not allowed on %v", ErrNotForSlot, k.slot)
	}
	a, ok := k.algorithm.(KeyAgreer)
	if !ok {
		return nil, errorf("ECDH with %v: %v keys do not agree secrets%s", k.slot, k.algorithm.ID(), instead(k.algorithm))
	}
	z, err := a.ECDH(ctx, k, peer, o)
	if err != nil {
		return nil, errorf("ECDH with %v: %w", k.slot, err)
	}
	return z, nil
}

// Decapsulate is the shared key ciphertext encapsulates to the key, the
// private key of a key encapsulation mechanism: an algorithm from outside
// the package that is a [KeyDecapsulator], such as ML-KEM's, since SP
// 800-78-5 lists none. It is for the key management keys, 9D and the retired
// 82 to 95, as decryption is. The shared key is the caller's to clear.
func (k *Key) Decapsulate(ctx context.Context, ciphertext []byte, o ...Option) ([]byte, error) {
	if !k.slot.KeyEstablishment() {
		return nil, errorf("%w: %v decapsulates nothing", ErrNotForSlot, k.slot)
	}
	a, ok := k.algorithm.(KeyDecapsulator)
	if !ok {
		return nil, errorf("decapsulate with %v: %v keys do not decapsulate%s", k.slot, k.algorithm.ID(), instead(k.algorithm))
	}
	shared, err := a.Decapsulate(ctx, k, ciphertext, o)
	if err != nil {
		return nil, errorf("decapsulate with %v: %w", k.slot, err)
	}
	return shared, nil
}
