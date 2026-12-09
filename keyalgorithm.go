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
	"github.com/smartcard-go/piv/internal/wire"
)

// keyAlgorithm is how the package uses a key of one asymmetric algorithm
// through the card: how its public key is told and read, and what the card
// does with the private key. Each algorithm is one entry of keyAlgorithms,
// and another is another entry: [Card.KeyFor], [Card.GenerateKey],
// [Card.Authenticate] and [Key]'s operations look it up rather than know it.
type keyAlgorithm struct {
	id Algorithm

	// of reports whether public is a key of this algorithm.
	of func(public crypto.PublicKey) bool

	// parse reads a public key of this algorithm from the template GENERATE
	// ASYMMETRIC KEY PAIR answers with, part 2 table 12.
	parse func(t wire.PublicKeyTemplate) (crypto.PublicKey, error)

	// challenge is the hash whose size a challenge to the key takes, for
	// PKI-AUTH and PKI-CAK; zero for an algorithm that does not sign.
	challenge crypto.Hash

	// sign, decrypt and agree have the card use the private key, part 2
	// Appendix A.4 and A.5, and check what it answers; nil where the
	// algorithm does not do that. Their errors are wrapped by Key's.
	sign    func(ctx context.Context, k *Key, digest []byte, opts crypto.SignerOpts, o []KeyOption) ([]byte, error)
	decrypt func(ctx context.Context, k *Key, ciphertext []byte, opts crypto.DecrypterOpts, o []KeyOption) ([]byte, error)
	agree   func(ctx context.Context, k *Key, peer *ecdh.PublicKey, o []KeyOption) ([]byte, error)
}

// keyAlgorithms are the asymmetric algorithms of SP 800-78-5 table 9.
var keyAlgorithms = []*keyAlgorithm{
	rsaAlgorithm(RSA1024, 1024),
	rsaAlgorithm(RSA2048, 2048),
	rsaAlgorithm(RSA3072, 3072),
	eccAlgorithm(ECCP256, elliptic.P256(), crypto.SHA256),
	eccAlgorithm(ECCP384, elliptic.P384(), crypto.SHA384),
}

// keyAlgorithmFor is the algorithm id names, if it is an asymmetric one.
func keyAlgorithmFor(id Algorithm) (*keyAlgorithm, bool) {
	for _, a := range keyAlgorithms {
		if a.id == id {
			return a, true
		}
	}
	return nil, false
}

// keyAlgorithmOf is the algorithm public is a key of.
func keyAlgorithmOf(public crypto.PublicKey) (*keyAlgorithm, error) {
	for _, a := range keyAlgorithms {
		if a.of(public) {
			return a, nil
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

// instead says what a key of the algorithm does where it does not do what
// was asked, for an error.
func (a *keyAlgorithm) instead() string {
	switch {
	case a.agree != nil:
		return "; agree a secret with ECDH"
	case a.decrypt != nil:
		return "; decrypt with it"
	}
	return ""
}

// The algorithms' keys are used through GENERAL AUTHENTICATE, the request
// in a template of part 2 table 7.
func (k *Key) challenge(ctx context.Context, o []KeyOption, request wire.KeyTemplate) ([]byte, error) {
	return k.card.withPIN(ctx, o, func() ([]byte, error) {
		return k.card.response(ctx, k.algorithm.id, byte(k.slot), request)
	})
}

// RSA, part 2 Appendix A.4 and A.5.1: the card applies the private key
// alone, and the padding is made and taken off here.

func rsaAlgorithm(id Algorithm, bits int) *keyAlgorithm {
	return &keyAlgorithm{
		id: id,
		of: func(public crypto.PublicKey) bool {
			pub, ok := public.(*rsa.PublicKey)
			return ok && pub != nil && pub.N != nil && pub.N.BitLen() == bits
		},
		parse: func(t wire.PublicKeyTemplate) (crypto.PublicKey, error) {
			if len(t.Modulus) == 0 || len(t.Exponent) == 0 {
				return nil, errors.New("an RSA key without its modulus (81) and exponent (82)")
			}
			e := new(big.Int).SetBytes(t.Exponent)
			if !e.IsInt64() || e.Int64() >= 1<<31 || e.Int64() < 3 {
				return nil, errorf("a public exponent of %v", e)
			}
			pub := &rsa.PublicKey{N: new(big.Int).SetBytes(t.Modulus), E: int(e.Int64())}
			if pub.N.BitLen() != bits {
				return nil, errorf("an RSA key of %d bits for %v", pub.N.BitLen(), id)
			}
			return pub, nil
		},
		challenge: crypto.SHA256,
		sign:      signRSA,
		decrypt:   decryptRSA,
	}
}

func signRSA(ctx context.Context, k *Key, digest []byte, opts crypto.SignerOpts, o []KeyOption) ([]byte, error) {
	pub := k.public.(*rsa.PublicKey) //nolint:forcetypeassert // of told it so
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
	sig, err := k.challenge(ctx, o, wire.KeyTemplate{Challenge: em})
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

func decryptRSA(ctx context.Context, k *Key, ciphertext []byte, opts crypto.DecrypterOpts, o []KeyOption) ([]byte, error) {
	pub := k.public.(*rsa.PublicKey) //nolint:forcetypeassert // of told it so
	if len(ciphertext) != pub.Size() {
		return nil, rsa.ErrDecryption
	}
	em, err := k.challenge(ctx, o, wire.KeyTemplate{Challenge: ciphertext})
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

func eccAlgorithm(id Algorithm, curve elliptic.Curve, challenge crypto.Hash) *keyAlgorithm {
	return &keyAlgorithm{
		id: id,
		of: func(public crypto.PublicKey) bool {
			pub, ok := public.(*ecdsa.PublicKey)
			return ok && pub != nil && pub.Curve == curve
		},
		parse: func(t wire.PublicKeyTemplate) (crypto.PublicKey, error) {
			return ecdsa.ParseUncompressedPublicKey(curve, t.Point)
		},
		challenge: challenge,
		sign:      signECDSA,
		agree:     agreeECDH,
	}
}

func signECDSA(ctx context.Context, k *Key, digest []byte, opts crypto.SignerOpts, o []KeyOption) ([]byte, error) {
	pub := k.public.(*ecdsa.PublicKey) //nolint:forcetypeassert // of told it so
	if _, ok := opts.(*rsa.PSSOptions); ok {
		return nil, errors.New("PSS is RSA's, and the key is ECC")
	}
	input := fitDigest(digest, (pub.Curve.Params().BitSize+7)/8)
	sig, err := k.challenge(ctx, o, wire.KeyTemplate{Challenge: input})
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

func agreeECDH(ctx context.Context, k *Key, peer *ecdh.PublicKey, o []KeyOption) ([]byte, error) {
	pub := k.public.(*ecdsa.PublicKey) //nolint:forcetypeassert // of told it so
	own, err := pub.ECDH()
	if err != nil {
		return nil, err
	}
	if own.Curve() != peer.Curve() {
		return nil, errors.New("the peer's key is on another curve")
	}
	z, err := k.challenge(ctx, o, wire.KeyTemplate{Exponentiation: peer.Bytes()})
	if err != nil {
		return nil, err
	}
	if size := (pub.Curve.Params().BitSize + 7) / 8; len(z) != size {
		clear(z)
		return nil, errorf("a shared secret of %d bytes, not %d", len(z), size)
	}
	return z, nil
}
