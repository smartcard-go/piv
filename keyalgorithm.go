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

	"github.com/smartcard-go/piv/internal/pkcs1"
)

// KeyAlgorithm is how keys of one asymmetric algorithm are used through the
// card: which public keys are its, and how the card's answer to GENERATE
// ASYMMETRIC KEY PAIR gives one. The package has those of SP 800-78-5 table
// 9. Another, such as a card maker's, or a post-quantum one before SP 800-78
// lists any, comes from outside the package, given with [WithKeyAlgorithms];
// SP 800-78-5's always come first, so one from outside adds an algorithm but
// never replaces one of the standard's.
//
// What a key of the algorithm does, it does by implementing [KeySigner],
// [KeyMessageSigner], [KeyDecrypter], [KeyAgreer] or [KeyDecapsulator], each
// built on [Key.Challenge] or [Key.Exponentiate], GENERAL AUTHENTICATE as SP
// 800-73-5 part 2 Appendix A uses it. Each should check the card's answer
// before returning it, as the package's own algorithms do.
type KeyAlgorithm interface {
	// ID is the algorithm's identifier, as GENERAL AUTHENTICATE's P1 and
	// GENERATE ASYMMETRIC KEY PAIR's mechanism (80) name it.
	ID() Algorithm

	// Owns reports whether public is a key of the algorithm.
	Owns(public crypto.PublicKey) bool

	// ParsePublicKey is the public key in t, as the card answered GENERATE
	// ASYMMETRIC KEY PAIR for the algorithm.
	ParsePublicKey(t PublicKeyTemplate) (crypto.PublicKey, error)
}

// PublicKeyTemplate is a public key as GENERATE ASYMMETRIC KEY PAIR answers
// with it, in 7F49, SP 800-73-5 part 2 table 12: the elements the standard
// names, and the whole template, for elements of a card maker's.
type PublicKeyTemplate struct {
	Modulus  []byte // 81: an RSA key's
	Exponent []byte // 82: an RSA key's public exponent
	Point    []byte // 86: an ECC key's point, 04 ‖ X ‖ Y, or another key's encoding
	Raw      []byte // 7F49's value, every element
}

// KeySigner is an algorithm whose keys sign a digest, as [Key.Sign] has
// them: SP 800-78-5's RSA and ECC.
type KeySigner interface {
	Sign(ctx context.Context, k *Key, digest []byte, opts crypto.SignerOpts, o []Option) ([]byte, error)
}

// KeyMessageSigner is an algorithm whose keys sign a message itself, rather
// than its digest, as [Key.SignMessage] has them, such as ML-DSA. One that
// is no [KeySigner] signs nothing else.
type KeyMessageSigner interface {
	SignMessage(ctx context.Context, k *Key, message []byte, opts crypto.SignerOpts, o []Option) ([]byte, error)
}

// KeyDecrypter is an algorithm whose keys decrypt, as [Key.Decrypt] has
// them: SP 800-78-5's RSA.
type KeyDecrypter interface {
	Decrypt(ctx context.Context, k *Key, ciphertext []byte, opts crypto.DecrypterOpts, o []Option) ([]byte, error)
}

// KeyAgreer is an algorithm whose keys agree a secret with ECDH, as
// [Key.ECDH] has them: SP 800-78-5's ECC.
type KeyAgreer interface {
	ECDH(ctx context.Context, k *Key, peer *ecdh.PublicKey, o []Option) ([]byte, error)
}

// KeyDecapsulator is an algorithm of a key encapsulation mechanism, whose
// keys decapsulate, as [Key.Decapsulate] has them, such as ML-KEM. SP
// 800-78-5 lists none.
type KeyDecapsulator interface {
	Decapsulate(ctx context.Context, k *Key, ciphertext []byte, o []Option) ([]byte, error)
}

// challengeHasher is an algorithm whose keys sign a challenge of a hash of
// its own: ECC on P-384's, SHA-384.
type challengeHasher interface {
	challengeHash() crypto.Hash
}

// standardAlgorithms are the asymmetric algorithms of SP 800-78-5 table 9.
var standardAlgorithms = []KeyAlgorithm{
	rsaAlgorithm{RSA1024, 1024},
	rsaAlgorithm{RSA2048, 2048},
	rsaAlgorithm{RSA3072, 3072},
	eccAlgorithm{ECCP256, elliptic.P256(), crypto.SHA256},
	eccAlgorithm{ECCP384, elliptic.P384(), crypto.SHA384},
}

// keyAlgorithmFor is the algorithm id names: the standard's, or else one of
// extra.
func keyAlgorithmFor(id Algorithm, extra []KeyAlgorithm) (KeyAlgorithm, bool) {
	for _, list := range [][]KeyAlgorithm{standardAlgorithms, extra} {
		for _, a := range list {
			if a.ID() == id {
				return a, true
			}
		}
	}
	return nil, false
}

// keyAlgorithmOf is the algorithm public is a key of: the standard's, or
// else one of extra.
func keyAlgorithmOf(public crypto.PublicKey, extra []KeyAlgorithm) (KeyAlgorithm, error) {
	for _, list := range [][]KeyAlgorithm{standardAlgorithms, extra} {
		for _, a := range list {
			if a.Owns(public) {
				return a, nil
			}
		}
	}
	switch pub := public.(type) {
	case *rsa.PublicKey:
		if pub != nil && pub.N != nil {
			return nil, errorf("%w: RSA of %d bits", ErrUnsupportedKey, pub.N.BitLen())
		}
	case *ecdsa.PublicKey:
		if pub != nil && pub.Curve != nil {
			return nil, errorf("%w: ECC on %s", ErrUnsupportedKey, pub.Curve.Params().Name)
		}
	}
	return nil, errorf("%w: %T", ErrUnsupportedKey, public)
}

// instead says what a key of algorithm a does where it does not do what was
// asked, for an error.
func instead(a KeyAlgorithm) string {
	switch a.(type) {
	case KeyAgreer:
		return "; agree a secret with ECDH"
	case KeyDecrypter:
		return "; decrypt with it"
	case KeyDecapsulator:
		return "; decapsulate with it"
	}
	return ""
}

// RSA, part 2 Appendix A.4 and A.5.1: the card applies the private key
// alone, and the padding is made and taken off here.

type rsaAlgorithm struct {
	id   Algorithm
	bits int
}

func (a rsaAlgorithm) ID() Algorithm { return a.id }

func (a rsaAlgorithm) Owns(public crypto.PublicKey) bool {
	pub, ok := public.(*rsa.PublicKey)
	return ok && pub != nil && pub.N != nil && pub.N.BitLen() == a.bits
}

func (a rsaAlgorithm) ParsePublicKey(t PublicKeyTemplate) (crypto.PublicKey, error) {
	if len(t.Modulus) == 0 || len(t.Exponent) == 0 {
		return nil, errors.New("an RSA key without its modulus (81) and exponent (82)")
	}
	e := new(big.Int).SetBytes(t.Exponent)
	if !e.IsInt64() || e.Int64() >= 1<<31 || e.Int64() < 3 {
		return nil, errorf("a public exponent of %v", e)
	}
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(t.Modulus), E: int(e.Int64())}
	if pub.N.BitLen() != a.bits {
		return nil, errorf("an RSA key of %d bits for %v", pub.N.BitLen(), a.id)
	}
	return pub, nil
}

func (rsaAlgorithm) Sign(ctx context.Context, k *Key, digest []byte, opts crypto.SignerOpts, o []Option) ([]byte, error) {
	pub := k.public.(*rsa.PublicKey) //nolint:forcetypeassert // Owns told it so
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

func (rsaAlgorithm) Decrypt(ctx context.Context, k *Key, ciphertext []byte, opts crypto.DecrypterOpts, o []Option) ([]byte, error) {
	pub := k.public.(*rsa.PublicKey) //nolint:forcetypeassert // Owns told it so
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

// ECC, part 2 Appendix A.4 and A.5.2: the card signs a digest with ECDSA,
// and computes the ECC CDH primitive.

type eccAlgorithm struct {
	id        Algorithm
	curve     elliptic.Curve
	challenge crypto.Hash
}

func (a eccAlgorithm) ID() Algorithm { return a.id }

func (a eccAlgorithm) Owns(public crypto.PublicKey) bool {
	pub, ok := public.(*ecdsa.PublicKey)
	return ok && pub != nil && pub.Curve == a.curve
}

func (a eccAlgorithm) ParsePublicKey(t PublicKeyTemplate) (crypto.PublicKey, error) {
	return ecdsa.ParseUncompressedPublicKey(a.curve, t.Point)
}

func (a eccAlgorithm) challengeHash() crypto.Hash { return a.challenge }

func (eccAlgorithm) Sign(ctx context.Context, k *Key, digest []byte, opts crypto.SignerOpts, o []Option) ([]byte, error) {
	pub := k.public.(*ecdsa.PublicKey) //nolint:forcetypeassert // Owns told it so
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

func (eccAlgorithm) ECDH(ctx context.Context, k *Key, peer *ecdh.PublicKey, o []Option) ([]byte, error) {
	pub := k.public.(*ecdsa.PublicKey) //nolint:forcetypeassert // Owns told it so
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
