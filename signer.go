package piv

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"io"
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
// [crypto.Decrypter] for an RSA key, [Decrypter.ECDH] for an ECC one, and a
// [crypto.Decapsulator] for a key encapsulation mechanism's.
type Decrypter struct{ r *remote }

var (
	_ crypto.MessageSigner = (*Signer)(nil)
	_ crypto.Decrypter     = (*Decrypter)(nil)
	_ crypto.Decapsulator  = (*Decrypter)(nil)
)

// NewSigner is the key in slot s of the card t reaches, a signing slot. Its
// public key is the slot's certificate's, read in one transaction now, or
// [WithPublicKey]'s, and then t is not used until the key is. The options
// are [WithPIN], [WithPublicKey], [WithChannel], [WithSecureChannel] or
// [WithSecureMessaging] to speak to the card through a secure channel, and
// [WithKeyAlgorithms] for a key of an algorithm from outside the package.
//
// ctx bounds the Signer's life, not only its making: once it is done, an
// operation under way gives up, whether waiting for the card, for a PIN or
// for the card's work, and every later one fails. Give it a context that
// lasts as long as the key is wanted, such as the program's, and cancel it
// to stop. An operation bounded more closely takes a context of its own,
// with [Signer.SignContext].
func NewSigner[T Transmitter](ctx context.Context, t Transport[T], s Slot, o ...Option) (*Signer, error) {
	if !s.Signing() {
		return nil, errorf("%w: %v signs nothing", ErrNotForSlot, s)
	}
	r, err := newRemote(ctx, t, s, o)
	if err != nil {
		return nil, err
	}
	switch r.algorithm.(type) {
	case KeySigner, KeyMessageSigner:
	default:
		return nil, errorf("%v keys do not sign", r.algorithm.ID())
	}
	return &Signer{r}, nil
}

// NewDecrypter is the key in slot s of the card t reaches, a key management
// slot, as [NewSigner] makes a signing one's: ctx bounds its life.
func NewDecrypter[T Transmitter](ctx context.Context, t Transport[T], s Slot, o ...Option) (*Decrypter, error) {
	if !s.KeyEstablishment() {
		return nil, errorf("%w: %v establishes no keys", ErrNotForSlot, s)
	}
	r, err := newRemote(ctx, t, s, o)
	if err != nil {
		return nil, err
	}
	switch r.algorithm.(type) {
	case KeyDecrypter, KeyAgreer, KeyDecapsulator:
	default:
		return nil, errorf("%v keys neither decrypt, agree nor decapsulate", r.algorithm.ID())
	}
	return &Decrypter{r}, nil
}

// Public is the key's public key.
func (s *Signer) Public() crypto.PublicKey { return s.r.public }

// Slot is the slot the key is in.
func (s *Signer) Slot() Slot { return s.r.slot }

// Sign signs digest as [Key.Sign] does, in a transaction of its own, bounded
// by the context the Signer was made with. The random source is not used.
func (s *Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.SignContext(context.Background(), digest, opts)
}

// SignContext is Sign, bounded by ctx as well: it gives up when either is
// done.
func (s *Signer) SignContext(ctx context.Context, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.r.use(ctx, func(ctx context.Context, k *Key) ([]byte, error) {
		return k.Sign(ctx, digest, opts, s.r.pin...)
	})
}

// SignMessage signs message as [Key.SignMessage] does, hashing it first, in
// a transaction of its own, bounded by the context the Signer was made with.
func (s *Signer) SignMessage(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.SignMessageContext(context.Background(), message, opts)
}

// SignMessageContext is SignMessage, bounded by ctx as well.
func (s *Signer) SignMessageContext(ctx context.Context, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.r.use(ctx, func(ctx context.Context, k *Key) ([]byte, error) {
		return k.SignMessage(ctx, message, opts, s.r.pin...)
	})
}

// Public is the key's public key.
func (d *Decrypter) Public() crypto.PublicKey { return d.r.public }

// Slot is the slot the key is in.
func (d *Decrypter) Slot() Slot { return d.r.slot }

// Decrypt decrypts ciphertext with an RSA key as [Key.Decrypt] does, in a
// transaction of its own, bounded by the context the Decrypter was made with.
// The random source is not used.
func (d *Decrypter) Decrypt(_ io.Reader, ciphertext []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	return d.DecryptContext(context.Background(), ciphertext, opts)
}

// DecryptContext is Decrypt, bounded by ctx as well: it gives up when either
// is done.
func (d *Decrypter) DecryptContext(ctx context.Context, ciphertext []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	return d.r.use(ctx, func(ctx context.Context, k *Key) ([]byte, error) {
		return k.Decrypt(ctx, ciphertext, opts, d.r.pin...)
	})
}

// ECDH is the shared secret of an ECC key and peer, as [Key.ECDH] has it, in
// a transaction of its own, bounded by ctx and the context the Decrypter was
// made with.
func (d *Decrypter) ECDH(ctx context.Context, peer *ecdh.PublicKey) ([]byte, error) {
	return d.r.use(ctx, func(ctx context.Context, k *Key) ([]byte, error) {
		return k.ECDH(ctx, peer, d.r.pin...)
	})
}

// Decapsulate is the shared key ciphertext encapsulates to the key, as
// [Key.Decapsulate] has it, in a transaction of its own, bounded by the
// context the Decrypter was made with.
func (d *Decrypter) Decapsulate(ciphertext []byte) ([]byte, error) {
	return d.DecapsulateContext(context.Background(), ciphertext)
}

// DecapsulateContext is Decapsulate, bounded by ctx as well.
func (d *Decrypter) DecapsulateContext(ctx context.Context, ciphertext []byte) ([]byte, error) {
	return d.r.use(ctx, func(ctx context.Context, k *Key) ([]byte, error) {
		return k.Decapsulate(ctx, ciphertext, d.r.pin...)
	})
}

// Encapsulator is the key's public key, where it is a key encapsulation
// mechanism's, such as an *mlkem.EncapsulationKey768; nil where not.
func (d *Decrypter) Encapsulator() crypto.Encapsulator {
	e, _ := d.r.public.(crypto.Encapsulator)
	return e
}

// remote is a key in a slot of a card reached through a Transport, used one
// transaction at a time.
type remote struct {
	turn     chan struct{} // holds a token while an operation is under way
	transact func(context.Context, func(*Card, bool) error) error
	life     context.Context //nolint:containedctx // a crypto.Signer's Sign takes none: the key's life bounds it

	slot      Slot
	public    crypto.PublicKey
	algorithm KeyAlgorithm
	pin       []Option

	// The PIN Card.PrimaryPIN found, kept from one transaction to the next
	// until the card is fresh.
	primary Reference
	known   bool
}

func newRemote[T Transmitter](ctx context.Context, t Transport[T], s Slot, o []Option) (*remote, error) {
	opts := optionsOf(o)
	r := &remote{transact: transact(t, opts), life: ctx, turn: make(chan struct{}, 1), slot: s, public: opts.public}
	if opts.pin != nil {
		r.pin = []Option{WithPIN(opts.pin)}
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
	a, err := keyAlgorithmOf(r.public, opts.algorithms)
	if err != nil {
		return nil, err
	}
	r.algorithm = a
	return r, nil
}

// use runs op with the key in one transaction, bounded by ctx and by the
// key's life, whichever ends first.
func (r *remote) use(ctx context.Context, op func(context.Context, *Key) ([]byte, error)) ([]byte, error) {
	if err := r.life.Err(); err != nil {
		return nil, errorf("the key's context is done: %w", err)
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stop := context.AfterFunc(r.life, func() { cancel(context.Cause(r.life)) }) //nolint:contextcheck // the key's life ends the operation too, on purpose
	defer stop()
	select { // wait for any operation under way, as long as ctx lets
	case r.turn <- struct{}{}:
	case <-ctx.Done():
		return nil, errorf("wait for the key: %w", context.Cause(ctx))
	}
	defer func() { <-r.turn }()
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
