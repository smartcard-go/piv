package piv

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rsa"
	"errors"
	"io"

	"github.com/smartcard-go/piv/internal/pkcs1"
)

// Key establishment with a key management key, SP 800-73-5 part 2 Appendix
// A.5: RSA decryption, A.5.1, and ECDH, A.5.2.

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
