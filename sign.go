package piv

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"errors"
	"io"

	"github.com/smartcard-go/piv/internal/pkcs1"
)

// Signing with a key, SP 800-73-5 part 2 Appendix A.4.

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
