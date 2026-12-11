package piv

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"errors"
	"io"
	"sync"
)

// Keys for as long as a program likes, a transaction for each operation. Not
// of SP 800-73, whose keys are used within a transaction, as Key is.

// ErrClosed is returned by a [Signer] or [Decrypter] after Close has been
// called on it.
var ErrClosed = errors.New("the key is closed")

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
	_ io.Closer            = (*Signer)(nil)
	_ io.Closer            = (*Decrypter)(nil)
)

// NewSigner is the key in slot s of the card t reaches, a signing slot, whose
// public key is public: an *rsa.PublicKey or *ecdsa.PublicKey, such as
// [Card.GenerateKey] returned, or one of a registered algorithm's. Nil reads
// the slot's certificate, in one transaction bounded by ctx; given, t is not
// used until the key is. The options are [WithPIN], [WithChannel], and
// [WithSecureChannel] or [WithSecureMessaging] to speak to the card through a
// secure channel.
//
// ctx bounds only the initial certificate lookup when public is nil; call
// [Signer.Close] to cancel in-flight operations and stop further use. An
// individual operation takes a context of its own with [Signer.SignContext].
func NewSigner[T Transmitter](ctx context.Context, t Transport[T], s Slot, public crypto.PublicKey, o ...Option) (*Signer, error) {
	if !s.Signing() {
		return nil, errorf("%w: %v signs nothing", ErrNotForSlot, s)
	}
	r, err := newRemote(ctx, t, s, public, o)
	if err != nil {
		return nil, err
	}
	return &Signer{r}, nil
}

// NewDecrypter is the key in slot s of the card t reaches, a key management
// slot, as [NewSigner] makes a signing one's: ctx bounds only the initial
// certificate lookup when public is nil, and [Decrypter.Close] stops it.
func NewDecrypter[T Transmitter](ctx context.Context, t Transport[T], s Slot, public crypto.PublicKey, o ...Option) (*Decrypter, error) {
	if !s.KeyEstablishment() {
		return nil, errorf("%w: %v establishes no keys", ErrNotForSlot, s)
	}
	r, err := newRemote(ctx, t, s, public, o)
	if err != nil {
		return nil, err
	}
	return &Decrypter{r}, nil
}

// Public is the key's public key.
func (s *Signer) Public() crypto.PublicKey { return s.r.public }

// Slot is the slot the key is in.
func (s *Signer) Slot() Slot { return s.r.slot }

// Close cancels any operation under way and causes subsequent operations to
// fail with [ErrClosed]. Close is safe to call more than once.
func (s *Signer) Close() error { return s.r.close() }

// Sign signs digest as [Key.Sign] does, in a transaction of its own. The
// random source is not used.
func (s *Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.SignContext(context.Background(), digest, opts)
}

// SignContext is Sign, bounded by ctx: it gives up when ctx is done or
// [Signer.Close] is called.
func (s *Signer) SignContext(ctx context.Context, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.r.use(ctx, func(ctx context.Context, k *Key) ([]byte, error) {
		return k.Sign(ctx, digest, opts)
	})
}

// SignMessage signs message as [Key.SignMessage] does, hashing it first, in
// a transaction of its own.
func (s *Signer) SignMessage(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.SignMessageContext(context.Background(), message, opts)
}

// SignMessageContext is SignMessage, bounded by ctx: it gives up when ctx is
// done or [Signer.Close] is called.
func (s *Signer) SignMessageContext(ctx context.Context, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.r.use(ctx, func(ctx context.Context, k *Key) ([]byte, error) {
		return k.SignMessage(ctx, message, opts)
	})
}

// Public is the key's public key.
func (d *Decrypter) Public() crypto.PublicKey { return d.r.public }

// Slot is the slot the key is in.
func (d *Decrypter) Slot() Slot { return d.r.slot }

// Close cancels any operation under way and causes subsequent operations to
// fail with [ErrClosed]. Close is safe to call more than once.
func (d *Decrypter) Close() error { return d.r.close() }

// Decrypt decrypts ciphertext with an RSA key as [Key.Decrypt] does, in a
// transaction of its own. The random source is not used.
func (d *Decrypter) Decrypt(_ io.Reader, ciphertext []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	return d.DecryptContext(context.Background(), ciphertext, opts)
}

// DecryptContext is Decrypt, bounded by ctx: it gives up when ctx is done or
// [Decrypter.Close] is called.
func (d *Decrypter) DecryptContext(ctx context.Context, ciphertext []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	return d.r.use(ctx, func(ctx context.Context, k *Key) ([]byte, error) {
		return k.Decrypt(ctx, ciphertext, opts)
	})
}

// ECDH is the shared secret of an ECC key and peer, as [Key.ECDH] has it, in
// a transaction of its own, bounded by ctx and [Decrypter.Close].
func (d *Decrypter) ECDH(ctx context.Context, peer *ecdh.PublicKey) ([]byte, error) {
	return d.r.use(ctx, func(ctx context.Context, k *Key) ([]byte, error) {
		return k.ECDH(ctx, peer)
	})
}

// remote is a key in a slot of a card reached through a Transport, used one
// transaction at a time.
type remote struct {
	turn     chan struct{} // holds a token while an operation is under way
	transact func(context.Context, func(*Card, bool) error) error

	closeOnce sync.Once
	closed    chan struct{}

	slot   Slot
	public crypto.PublicKey

	primary *primaryPIN // kept from one transaction to the next until the card is fresh
}

func newRemote[T Transmitter](ctx context.Context, t Transport[T], s Slot, public crypto.PublicKey, o []Option) (*remote, error) {
	opts, err := optionsOf(o)
	if err != nil {
		return nil, err
	}
	r := &remote{
		transact: transact(t, opts),
		turn:     make(chan struct{}, 1),
		closed:   make(chan struct{}),
		slot:     s,
		public:   public,
		primary:  &primaryPIN{},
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
	if _, _, err := algorithmOf(r.public, opts.keyAlgs...); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *remote) close() error {
	r.closeOnce.Do(func() { close(r.closed) })
	return nil
}

// use runs op with the key in one transaction, bounded by ctx and by close,
// whichever happens first.
func (r *remote) use(ctx context.Context, op func(context.Context, *Key) ([]byte, error)) ([]byte, error) {
	select {
	case <-r.closed:
		return nil, errorf("%w", ErrClosed)
	default:
	}
	if err := ctx.Err(); err != nil {
		return nil, errorf("wait for the key: %w", context.Cause(ctx))
	}
	opCtx, cancel := context.WithCancelCause(ctx)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		select {
		case <-r.closed:
			cancel(ErrClosed)
		case <-opCtx.Done():
		}
	}()
	defer func() {
		cancel(nil)
		<-stopped
	}()
	select { // wait for any operation under way, as long as opCtx lets
	case r.turn <- struct{}{}:
	case <-opCtx.Done():
		if errors.Is(context.Cause(opCtx), ErrClosed) {
			return nil, errorf("%w", ErrClosed)
		}
		return nil, errorf("wait for the key: %w", context.Cause(opCtx))
	}
	defer func() { <-r.turn }()
	if opCtx.Err() != nil {
		if errors.Is(context.Cause(opCtx), ErrClosed) {
			return nil, errorf("%w", ErrClosed)
		}
		return nil, errorf("wait for the key: %w", context.Cause(opCtx))
	}
	var out []byte
	err := r.transact(opCtx, func(c *Card, fresh bool) error {
		if fresh {
			*r.primary = primaryPIN{} // the card is another, or reset: read its Discovery Object again
		}
		c.primary = r.primary
		key, err := c.KeyFor(r.slot, r.public)
		if err != nil {
			return err
		}
		out, err = op(opCtx, key)
		return err
	})
	if err != nil {
		if errors.Is(context.Cause(opCtx), ErrClosed) {
			return nil, errorf("%w", ErrClosed)
		}
		return nil, err
	}
	return out, nil
}
