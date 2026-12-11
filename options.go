package piv

import (
	"context"
	"errors"

	"github.com/smartcard-go/iso7816"
)

// The options of Do, NewSigner and NewDecrypter: how each transaction they
// make reaches the PIV application. Not of SP 800-73, but how this package's
// API is given what the standard leaves to the caller.

// PINPrompt asks for the PIN ref names, when the card wants it for a key: the
// Global PIN where the Discovery Object puts it first, else the application
// PIN. It is called only when the card answers that its security status is
// not satisfied; the PIN it returns is verified, cleared, and the operation
// tried once more. A key that needs no PIN, or whose PIN is already
// verified, never calls it; one whose PIN must be verified right before each
// use, such as the digital signature key's, calls it every time. ctx is the
// operation's: the card is held while the prompt runs, so it should give up
// when ctx is done.
//
// [Card.SetPINPrompt] gives a Card one; [WithPIN] gives one to the Cards
// [Do], [NewSigner] and [NewDecrypter] select.
type PINPrompt func(ctx context.Context, ref Reference) ([]byte, error)

// Option configures how [Do], [NewSigner] and [NewDecrypter] reach the PIV
// application in each transaction.
type Option func(*options)

type options struct {
	pin             PINPrompt
	channel         []ChannelOption
	secureChannel   func(ctx context.Context, t Transmitter) (Transmitter, error)
	secureMessaging *SecureMessagingOptions
	keyAlgs         []*KeyAlgorithm
}

// errTwoSecureChannels is WithSecureChannel and WithSecureMessaging given
// together.
var errTwoSecureChannels = errors.New("WithSecureChannel and WithSecureMessaging given together: one secure channel is set up")

func optionsOf(o []Option) (options, error) {
	var opts options
	for _, f := range o {
		if f != nil {
			f(&opts)
		}
	}
	if opts.secureChannel != nil && opts.secureMessaging != nil {
		return options{}, errorf("%w", errTwoSecureChannels)
	}
	for i, a := range opts.keyAlgs {
		if err := validateKeyAlgorithm(*a); err != nil {
			return options{}, err
		}
		for _, prev := range opts.keyAlgs[:i] {
			if prev.ID == a.ID {
				return options{}, errorf("key algorithm %v given more than once", a.ID)
			}
		}
	}
	return opts, nil
}

// secure is c speaking through the secure channel opts asks for, if any.
func (opts *options) secure(ctx context.Context, c *Card) (*Card, error) {
	switch {
	case opts.secureMessaging != nil:
		s, err := c.SecureMessaging(ctx, opts.secureMessaging)
		if err != nil {
			return nil, err
		}
		return s.Card, nil
	case opts.secureChannel != nil:
		t, err := opts.secureChannel(ctx, c.raw)
		if err != nil {
			return nil, errorf("open a secure channel: %w", err)
		}
		return &Card{
			ch:      iso7816.NewChannel(t, opts.channel...),
			chOpts:  c.chOpts,
			app:     c.app,
			raw:     c.raw,
			primary: c.primary,
			pin:     c.pin,
			keyAlgs: c.keyAlgs,
		}, nil
	}
	return c, nil
}

// WithPIN gives the Cards [Do], [NewSigner] and [NewDecrypter] select pin, as
// [Card.SetPINPrompt] does.
func WithPIN(pin PINPrompt) Option {
	return func(o *options) { o.pin = pin }
}

// WithChannel gives [Select] opts in each transaction, such as
// [WithExtendedLength].
func WithChannel(opts ...ChannelOption) Option {
	return func(o *options) { o.channel = append(o.channel, opts...) }
}

// WithKeyAlgorithm registers a custom [KeyAlgorithm] for the Cards [Do],
// [NewSigner] and [NewDecrypter] select, without modifying the global
// registry. It takes precedence over [RegisterKeyAlgorithm] and allows
// conflicting vendor algorithm identifiers to coexist safely in one process.
func WithKeyAlgorithm(a KeyAlgorithm) Option {
	return func(o *options) {
		alg := a
		o.keyAlgs = append(o.keyAlgs, &alg)
	}
}

// WithSecureChannel has each transaction speak to the card through a secure
// channel: once the PIV application is selected, in the clear, open is given
// what sends the card commands, sets the channel up over it, and returns
// what sends them through it, protected. A channel of GlobalPlatform's,
// SCP03 or SCP11, is one. Selecting an application ends such a channel, so
// one is set up again for each transaction. It and [WithSecureMessaging] are
// not given together.
//
// The Transmitter open returns is given whole commands where the channel
// options include [WithExtendedLength], and else commands chained into
// pieces, each to be protected on its own.
func WithSecureChannel(open func(ctx context.Context, t Transmitter) (Transmitter, error)) Option {
	return func(o *options) { o.secureChannel = open }
}

// WithSecureMessaging has each transaction speak to the card under PIV's own
// secure messaging, SP 800-73-5 part 2 §4, established as
// [Card.SecureMessaging] establishes it, its CVC checked as opts says; nil
// opts is the defaults. Over the contactless interface, the virtual contact
// interface it opens is what lets a key the PIN guards be used.
//
// Each transaction establishes keys afresh, checking the card's CVC and the
// content signing certificate's path: give opts.Signer, read once, to spare
// reading it each time.
func WithSecureMessaging(opts *SecureMessagingOptions) Option {
	if opts == nil {
		opts = &SecureMessagingOptions{}
	}
	return func(o *options) { o.secureMessaging = opts }
}
