package piv

import (
	"context"
	"slices"
)

// How the package reaches a card. Not of SP 800-73, which speaks of the card
// alone: a Transport is whatever holds the card for a transaction.

// Transport is a way to a card: it holds the card for one transaction, so
// that no other program uses it meanwhile, and runs fn with what sends it
// commands. Every way to a card is one: a reader through PC/SC, whose
// connection's Transact hands fn its transaction; a card in memory,
// [github.com/smartcard-go/piv/pivtest.Card]; or a card across a network or
// a relay.
//
// T is the transmitter a transaction hands fn, such as *pcsc.Tx, so that a
// Transport need import nothing of this package's, nor of iso7816's. Go
// infers it: [Do] and [NewSigner] are called with the Transport alone. Where T
// also has a Fresh() bool method, as *pcsc.Tx has, it says whether the card
// was reset, or replaced, since the transaction before, and what a [Signer]
// remembers of the card is forgotten.
//
// A Transport may connect lazily, keep its connection between transactions,
// and connect again where the card was reset or removed, as a PC/SC one does;
// whether others may use the card between transactions, shared or exclusive,
// is the Transport's to say.
type Transport[T Transmitter] interface {
	Transact(ctx context.Context, fn func(T) error) error
}

// Do runs fn on the PIV application of the card t reaches, in one
// transaction, and returns what fn does: for work that must be done together,
// such as authenticating the administrator, generating a key and putting its
// certificate, with no other program between the steps, and a PIN verified
// once for all of them. The [Card], and any [Key] taken from it, is good only
// while fn runs; [NewSigner] is a key for longer. The options are [WithPIN],
// [WithChannel], and [WithSecureChannel] or [WithSecureMessaging] to speak to
// the card through a secure channel.
//
// A card without a PIV application fails with [ErrNotFound], before fn runs.
func Do[T Transmitter, R any](ctx context.Context, t Transport[T], fn func(*Card) (R, error), o ...Option) (R, error) {
	var v R
	opts, err := optionsOf(o)
	if err != nil {
		return v, err
	}
	err = transact(t, opts)(ctx, func(c *Card, _ bool) error {
		var err error
		v, err = fn(c)
		return err
	})
	if err != nil {
		var zero R
		return zero, err
	}
	return v, nil
}

// freshTransmitter is a transmitter that says whether the card was reset, or
// replaced, since the transaction before, as *pcsc.Tx does.
type freshTransmitter interface {
	Fresh() bool
}

// transact is t as a function that selects the PIV application in each
// transaction, sets up the secure channel opts asks for, and says whether the
// card is fresh: reset, or replaced, since the transaction before, where the
// transmitter says so.
func transact[T Transmitter](t Transport[T], opts options) func(context.Context, func(*Card, bool) error) error {
	return func(ctx context.Context, fn func(*Card, bool) error) error {
		return t.Transact(ctx, func(tx T) error {
			card, err := Select(ctx, tx, opts.channel...)
			if err != nil {
				return err
			}
			f, ok := any(tx).(freshTransmitter)
			fresh := ok && f.Fresh()
			card.pin = opts.pin
			card.keyAlgs = slices.Clone(opts.keyAlgs)
			if card, err = opts.secure(ctx, card); err != nil {
				return err
			}
			return fn(card, fresh)
		})
	}
}
