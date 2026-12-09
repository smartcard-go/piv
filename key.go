package piv

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"

	"github.com/smartcard-go/piv/internal/pkcs1"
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
	alg, registered, err := algorithmOf(public)
	if err != nil {
		return nil, err
	}
	return &Key{card: c, slot: s, alg: alg, public: public, registered: registered}, nil
}

// algorithmOf is the algorithm of SP 800-78-5 table 9 that public is a key
// of, or else a registered one.
func algorithmOf(public crypto.PublicKey) (Algorithm, *KeyAlgorithm, error) {
	switch pub := public.(type) {
	case *rsa.PublicKey:
		switch pub.N.BitLen() {
		case 1024:
			return RSA1024, nil, nil
		case 2048:
			return RSA2048, nil, nil
		case 3072:
			return RSA3072, nil, nil
		}
		return 0, nil, errorf("%w: RSA of %d bits", ErrUnsupportedKey, pub.N.BitLen())
	case *ecdsa.PublicKey:
		switch pub.Curve {
		case elliptic.P256():
			return ECCP256, nil, nil
		case elliptic.P384():
			return ECCP384, nil, nil
		}
		return 0, nil, errorf("%w: ECC on %s", ErrUnsupportedKey, pub.Curve.Params().Name)
	}
	if a, ok := registeredOf(public); ok {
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
// it. With [WithPIN], a PIN the card wants first is asked for, verified, and
// the command sent again. [Key.Sign] and [Key.Decrypt] are built on it, and
// so is a registered [KeyAlgorithm].
func (k *Key) Challenge(ctx context.Context, challenge []byte, o ...Option) ([]byte, error) {
	return k.generalAuthenticate(ctx, wire.KeyTemplate{Challenge: challenge}, o)
}

// Exponentiate sends GENERAL AUTHENTICATE for the key, point in its dynamic
// authentication template (85) and a response asked for (82), and returns
// the response: the card combining the private key with the other party's
// public key, as SP 800-73-5 part 2 Appendix A.5.2 agrees a secret with it.
// [Key.ECDH] is built on it.
func (k *Key) Exponentiate(ctx context.Context, point []byte, o ...Option) ([]byte, error) {
	return k.generalAuthenticate(ctx, wire.KeyTemplate{Exponentiation: point}, o)
}

func (k *Key) generalAuthenticate(ctx context.Context, request wire.KeyTemplate, o []Option) ([]byte, error) {
	out, err := k.card.withPIN(ctx, o, func() ([]byte, error) {
		return k.card.response(ctx, k.alg, byte(k.slot), request)
	})
	if err != nil {
		return nil, errorf("general authenticate with %v: %w", k.slot, err)
	}
	return out, nil
}

// Sign signs digest, the hash of a message made off the card as opts says, as
// SP 800-73-5 part 2 Appendix A.4 has it:
//
//   - ECDSA: the card signs the digest, fitted to the curve's size as ECDSA
//     does, and the signature is ASN.1 DER, as [ecdsa.SignASN1] makes it.
//   - RSA: the digest is padded here, as PKCS #1 v1.5 or, with
//     [*rsa.PSSOptions], PSS, and the card applies the private key. A PSS
//     salt is at most the hash's size, as FIPS 186-5 has it:
//     [rsa.PSSSaltLengthAuto] is the hash's size.
//   - A registered algorithm signs as it has it: one that signs a message
//     itself takes it in place of a digest, with an opts whose HashFunc is
//     zero, as crypto.Signer has it.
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
	var (
		sig []byte
		err error
	)
	switch pub := k.public.(type) {
	case *ecdsa.PublicKey:
		sig, err = k.signECDSA(ctx, pub, digest, opts, o)
	case *rsa.PublicKey:
		sig, err = k.signRSA(ctx, pub, digest, opts, o)
	default:
		if k.registered.Sign == nil {
			return nil, errorf("sign with %v: %v keys do not sign", k.slot, k.alg)
		}
		sig, err = k.registered.Sign(ctx, k, digest, opts, o)
	}
	if err != nil {
		return nil, errorf("sign with %v: %w", k.slot, err)
	}
	return sig, nil
}

func (k *Key) signECDSA(ctx context.Context, pub *ecdsa.PublicKey, digest []byte, opts crypto.SignerOpts, o []Option) ([]byte, error) {
	if _, ok := opts.(*rsa.PSSOptions); ok {
		return nil, errors.New("PSS is RSA's, and the key is ECC")
	}
	sig, err := k.Challenge(ctx, fitDigest(digest, (pub.Curve.Params().BitSize+7)/8), o...)
	if err != nil {
		return nil, err
	}
	if !ecdsa.VerifyASN1(pub, digest, sig) {
		return nil, errors.New("the card's signature does not verify with the key's public key")
	}
	return sig, nil
}

// fitDigest is digest as an ECDSA card takes it: its leftmost size bytes, as
// ECDSA uses no more of a longer hash, or a shorter one with zeros before it,
// which is the same number.
func fitDigest(digest []byte, size int) []byte {
	if len(digest) >= size {
		return digest[:size]
	}
	return append(make([]byte, size-len(digest), size), digest...)
}

func (k *Key) signRSA(ctx context.Context, pub *rsa.PublicKey, digest []byte, opts crypto.SignerOpts, o []Option) ([]byte, error) {
	var (
		em  []byte
		err error
	)
	pss, isPSS := opts.(*rsa.PSSOptions)
	if isPSS {
		var salt int
		if salt, err = saltLength(pss); err == nil {
			em, err = pkcs1.EncodePSS(pss.Hash, digest, pub.N.BitLen()-1, salt)
		}
	} else {
		em, err = pkcs1.EncodeSignature(opts.HashFunc(), digest, pub.Size())
	}
	if err != nil {
		return nil, err
	}
	em = leftPad(em, pub.Size()) // EMSA-PSS's is a byte shorter where the modulus is 8n+1 bits
	sig, err := k.Challenge(ctx, em, o...)
	if err != nil {
		return nil, err
	}
	if len(sig) > pub.Size() {
		return nil, errorf("a signature of %d bytes from a key of %d", len(sig), pub.Size())
	}
	sig = leftPad(sig, pub.Size())
	if isPSS {
		err = rsa.VerifyPSS(pub, pss.Hash, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto})
	} else {
		err = rsa.VerifyPKCS1v15(pub, opts.HashFunc(), digest, sig)
	}
	if err != nil {
		return nil, errors.New("the card's signature does not verify with the key's public key")
	}
	return sig, nil
}

// saltLength is the PSS salt's length opts asks for: the hash's size for
// rsa.PSSSaltLengthAuto and rsa.PSSSaltLengthEqualsHash, and never more, as
// FIPS 186-5 §5.4 has it.
func saltLength(opts *rsa.PSSOptions) (int, error) {
	hLen := opts.Hash.Size()
	switch n := opts.SaltLength; {
	case n == rsa.PSSSaltLengthAuto, n == rsa.PSSSaltLengthEqualsHash:
		return hLen, nil
	case n < 0 || n > hLen:
		return 0, errorf("a PSS salt of %d bytes; FIPS 186-5 allows 0 to %d", n, hLen)
	default:
		return n, nil
	}
}

// leftPad is b with zeros before it to make size bytes.
func leftPad(b []byte, size int) []byte {
	if len(b) >= size {
		return b
	}
	return append(make([]byte, size-len(b), size), b...)
}

// SignMessage signs message as [Key.Sign] does: hashed first with opts' hash
// or, where that is zero, as it is, for a registered algorithm that signs a
// message itself.
func (k *Key) SignMessage(ctx context.Context, message []byte, opts crypto.SignerOpts, o ...Option) ([]byte, error) {
	if opts == nil {
		return nil, errorf("sign a message: no options; give the hash, such as crypto.SHA256")
	}
	h := opts.HashFunc()
	switch {
	case h == 0 && k.registered != nil:
		return k.Sign(ctx, message, opts, o...)
	case h == 0:
		return nil, errorf("sign a message: no hash; give one, such as crypto.SHA256")
	}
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
// OAEP. A key of a registered algorithm decrypts as it has it.
//
// Every padding failure is [rsa.ErrDecryption], whatever went wrong. With
// PKCS1v15DecryptOptions.SessionKeyLen set, a padding failure is not an error
// at all but a random key of that length, as [rsa.DecryptPKCS1v15SessionKey]
// recommends against Bleichenbacher's attack.
func (k *Key) Decrypt(ctx context.Context, ciphertext []byte, opts crypto.DecrypterOpts, o ...Option) ([]byte, error) {
	if !k.slot.KeyEstablishment() {
		return nil, errorf("%w: %v decrypts nothing", ErrNotForSlot, k.slot)
	}
	var (
		pt  []byte
		err error
	)
	switch pub := k.public.(type) {
	case *rsa.PublicKey:
		pt, err = k.decryptRSA(ctx, pub, ciphertext, opts, o)
	case *ecdsa.PublicKey:
		return nil, errorf("decrypt with %v: the key is ECC; agree a secret with ECDH", k.slot)
	default:
		if k.registered.Decrypt == nil {
			return nil, errorf("decrypt with %v: %v keys do not decrypt", k.slot, k.alg)
		}
		pt, err = k.registered.Decrypt(ctx, k, ciphertext, opts, o)
	}
	if err != nil {
		return nil, errorf("decrypt with %v: %w", k.slot, err)
	}
	return pt, nil
}

func (k *Key) decryptRSA(ctx context.Context, pub *rsa.PublicKey, ciphertext []byte, opts crypto.DecrypterOpts, o []Option) ([]byte, error) {
	if len(ciphertext) != pub.Size() {
		return nil, rsa.ErrDecryption
	}
	em, err := k.Challenge(ctx, ciphertext, o...)
	defer clear(em)
	if err != nil {
		return nil, err
	}
	if len(em) > pub.Size() {
		return nil, rsa.ErrDecryption
	}
	padded := leftPad(em, pub.Size())
	if len(em) < pub.Size() {
		defer clear(padded)
	}

	switch opts := opts.(type) {
	case nil:
		return pkcs1.DecodeEncryption(padded)
	case *rsa.PKCS1v15DecryptOptions:
		if opts.SessionKeyLen > 0 {
			return pkcs1.DecodeSessionKey(padded, opts.SessionKeyLen)
		}
		return pkcs1.DecodeEncryption(padded)
	case *rsa.OAEPOptions:
		mgf := opts.MGFHash
		if mgf == 0 {
			mgf = opts.Hash
		}
		return pkcs1.DecodeOAEP(padded, opts.Hash, mgf, opts.Label)
	}
	return nil, errorf("options %T are neither PKCS #1 v1.5's nor OAEP's", opts)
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
// ECC CDH primitive of SP 800-56A §5.7.1.2 with its private key. A key of a
// registered algorithm agrees as it has it. What a key agreement scheme
// derives from Z is the caller's; Z is theirs to clear.
func (k *Key) ECDH(ctx context.Context, peer *ecdh.PublicKey, o ...Option) ([]byte, error) {
	if !k.slot.KeyEstablishment() {
		return nil, errorf("%w: exponentiation is not allowed on %v", ErrNotForSlot, k.slot)
	}
	var (
		z   []byte
		err error
	)
	switch pub := k.public.(type) {
	case *ecdsa.PublicKey:
		z, err = k.agreeECDH(ctx, pub, peer, o)
	case *rsa.PublicKey:
		return nil, errorf("ECDH with %v: the key is RSA; decrypt with it", k.slot)
	default:
		if k.registered.ECDH == nil {
			return nil, errorf("ECDH with %v: %v keys do not agree secrets", k.slot, k.alg)
		}
		z, err = k.registered.ECDH(ctx, k, peer, o)
	}
	if err != nil {
		return nil, errorf("ECDH with %v: %w", k.slot, err)
	}
	return z, nil
}

func (k *Key) agreeECDH(ctx context.Context, pub *ecdsa.PublicKey, peer *ecdh.PublicKey, o []Option) ([]byte, error) {
	own, err := pub.ECDH()
	if err != nil {
		return nil, err
	}
	if own.Curve() != peer.Curve() {
		return nil, errors.New("the peer's key is on another curve")
	}
	z, err := k.Exponentiate(ctx, peer.Bytes(), o...)
	if err != nil {
		return nil, err
	}
	if size := (pub.Curve.Params().BitSize + 7) / 8; len(z) != size {
		clear(z)
		return nil, errorf("a shared secret of %d bytes, not %d", len(z), size)
	}
	return z, nil
}
