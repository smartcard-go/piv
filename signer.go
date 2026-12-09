package piv

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"io"
	"sync"
	"time"
)

// Signer is the key in a signing slot, 9A, 9C or 9E, for as long as a program
// likes rather than one transaction: a [crypto.Signer] and
// [crypto.MessageSigner] for crypto/tls, crypto/x509 and the like, made with
// [NewSigner]. Each operation is a transaction of its own, through the
// [Transport] it was made with: the PIV application selected, the PIN asked
// for with [WithPIN] where the card wants it, and the card's signature
// checked before it is returned. Between operations the card is free for
// others, where the Transport shares it. It is safe for concurrent use; the
// operations take turns.
type Signer struct{ r *remote }

// Decrypter is the key in a key management slot, 9D or a retired one, for as
// long as a program likes, as [Signer] is for a signing slot: a
// [crypto.Decrypter] for an RSA key, and [Decrypter.ECDH] for an ECC one.
type Decrypter struct{ r *remote }

var (
	_ crypto.MessageSigner = (*Signer)(nil)
	_ crypto.Decrypter     = (*Decrypter)(nil)
)

// NewSigner is the key in slot s of the card t reaches, a signing slot. Its
// public key is the slot's certificate's, read in one transaction now, or
// [WithPublicKey]'s, and then t is not used until the key is. The options
// are [WithPIN], [WithPublicKey], [WithTimeout] and [WithChannel].
func NewSigner[T Transmitter](ctx context.Context, t Transport[T], s Slot, o ...KeyOption) (*Signer, error) {
	if !s.Signing() {
		return nil, errorf("%w: %v signs nothing", ErrNotForSlot, s)
	}
	r, err := newRemote(ctx, t, s, o)
	if err != nil {
		return nil, err
	}
	if r.algorithm.sign == nil {
		return nil, errorf("%v keys do not sign", r.algorithm.id)
	}
	return &Signer{r}, nil
}

// NewDecrypter is the key in slot s of the card t reaches, a key management
// slot, as [NewSigner] makes a signing one's.
func NewDecrypter[T Transmitter](ctx context.Context, t Transport[T], s Slot, o ...KeyOption) (*Decrypter, error) {
	if !s.KeyEstablishment() {
		return nil, errorf("%w: %v establishes no keys", ErrNotForSlot, s)
	}
	r, err := newRemote(ctx, t, s, o)
	if err != nil {
		return nil, err
	}
	if r.algorithm.decrypt == nil && r.algorithm.agree == nil {
		return nil, errorf("%v keys neither decrypt nor agree", r.algorithm.id)
	}
	return &Decrypter{r}, nil
}

// Public is the key's public key.
func (s *Signer) Public() crypto.PublicKey { return s.r.public }

// Slot is the slot the key is in.
func (s *Signer) Slot() Slot { return s.r.slot }

// Sign signs digest as [Key.Sign] does, in a transaction of its own, bounded
// by [WithTimeout]. The random source is not used.
func (s *Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.SignContext(context.Background(), digest, opts)
}

// SignContext is Sign, bounded by ctx too.
func (s *Signer) SignContext(ctx context.Context, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.r.use(ctx, func(ctx context.Context, k *Key) ([]byte, error) {
		return k.Sign(ctx, digest, opts, s.r.pin...)
	})
}

// SignMessage signs message as [Key.SignMessage] does, hashing it first, in
// a transaction of its own.
func (s *Signer) SignMessage(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.r.use(context.Background(), func(ctx context.Context, k *Key) ([]byte, error) {
		return k.SignMessage(ctx, message, opts, s.r.pin...)
	})
}

// Public is the key's public key.
func (d *Decrypter) Public() crypto.PublicKey { return d.r.public }

// Slot is the slot the key is in.
func (d *Decrypter) Slot() Slot { return d.r.slot }

// Decrypt decrypts ciphertext with an RSA key as [Key.Decrypt] does, in a
// transaction of its own, bounded by [WithTimeout]. The random source is not
// used.
func (d *Decrypter) Decrypt(_ io.Reader, ciphertext []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	return d.DecryptContext(context.Background(), ciphertext, opts)
}

// DecryptContext is Decrypt, bounded by ctx too.
func (d *Decrypter) DecryptContext(ctx context.Context, ciphertext []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	return d.r.use(ctx, func(ctx context.Context, k *Key) ([]byte, error) {
		return k.Decrypt(ctx, ciphertext, opts, d.r.pin...)
	})
}

// ECDH is the shared secret of an ECC key and peer, as [Key.ECDH] has it, in
// a transaction of its own.
func (d *Decrypter) ECDH(ctx context.Context, peer *ecdh.PublicKey) ([]byte, error) {
	return d.r.use(ctx, func(ctx context.Context, k *Key) ([]byte, error) {
		return k.ECDH(ctx, peer, d.r.pin...)
	})
}

// remote is a key in a slot of a card reached through a Transport, used one
// transaction at a time.
type remote struct {
	mu       sync.Mutex
	transact func(context.Context, func(*Card, bool) error) error

	slot      Slot
	public    crypto.PublicKey
	algorithm *keyAlgorithm
	pin       []KeyOption
	timeout   time.Duration

	// The PIN Card.PrimaryPIN found, kept from one transaction to the next
	// until the card is fresh.
	primary Reference
	known   bool
}

func newRemote[T Transmitter](ctx context.Context, t Transport[T], s Slot, o []KeyOption) (*remote, error) {
	opts := optionsOf(o)
	r := &remote{transact: transact(t, opts.channel), slot: s, public: opts.public, timeout: opts.timeout}
	if opts.pin != nil {
		r.pin = []KeyOption{WithPIN(opts.pin)}
	}
	if r.public == nil {
		err := r.transact(ctx, func(c *Card, _ bool) error {
			cert, err := c.Certificate(ctx, s)
			if err == nil {
				r.public = cert.PublicKey
			}
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	a, err := keyAlgorithmOf(r.public)
	if err != nil {
		return nil, err
	}
	r.algorithm = a
	return r, nil
}

// use runs op with the key in one transaction, bounded by the timeout.
func (r *remote) use(ctx context.Context, op func(context.Context, *Key) ([]byte, error)) ([]byte, error) {
	if r.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.timeout)
		defer cancel()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []byte
	err := r.transact(ctx, func(c *Card, fresh bool) error {
		if fresh {
			r.known = false // the card is another, or reset: read its Discovery Object again
		}
		c.primary, c.known = r.primary, r.known
		var err error
		out, err = op(ctx, &Key{card: c, slot: r.slot, algorithm: r.algorithm, public: r.public})
		r.primary, r.known = c.primary, c.known
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
