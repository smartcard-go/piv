package piv

import (
	"context"
	"crypto"

	"github.com/smartcard-go/iso7816"
)

// The options of Do, NewSigner and NewDecrypter, and of an operation with a
// Key. They are not of SP 800-73, but how this package's API is given what
// the standard leaves to the caller: a PIN, a public key, a secure channel.

// Option configures [Do], [NewSigner], [NewDecrypter], or an operation with
// a [Key]. Each says what it is for; the others pass it over.
type Option func(*options)

type options struct {
	pin     func(context.Context, Reference) ([]byte, error)
	public  crypto.PublicKey
	channel []ChannelOption

	// secure sets up a secure channel over the card, the PIV application
	// selected, and returns the Card that speaks through it.
	secure func(ctx context.Context, c *Card, channel []ChannelOption) (*Card, error)

	generation []byte // elements GenerateKey adds to its template
}

func optionsOf(o []Option) options {
	var opts options
	for _, f := range o {
		f(&opts)
	}
	return opts
}

// WithPublicKey gives [NewSigner] or [NewDecrypter] the key's public key, an
// *rsa.PublicKey or *ecdsa.PublicKey, such as [Card.GenerateKey] returned,
// so that it need not read the slot's certificate: it then reaches the card
// first when the key is used.
func WithPublicKey(public crypto.PublicKey) Option {
	return func(o *options) { o.public = public }
}

// WithChannel gives [Do], [NewSigner] and [NewDecrypter] the options [Select]
// takes in each transaction, such as [WithExtendedLength].
func WithChannel(opts ...ChannelOption) Option {
	return func(o *options) { o.channel = append(o.channel, opts...) }
}

// WithGenerationElements has [Card.GenerateKey] add elements, BER-TLV
// encoded, to its control reference template (AC), after the algorithm: a
// card maker's, such as a policy for the new key, which SP 800-73-5 does not
// define and the package does not look into.
func WithGenerationElements(elements []byte) Option {
	return func(o *options) { o.generation = append(o.generation, elements...) }
}

// WithSecureChannel has [Do], [NewSigner] and [NewDecrypter] speak to the
// card through a secure channel, set up in each transaction: once the PIV
// application is selected, in the clear, open is given what sends the card
// commands, sets the channel up over it, and returns what sends them through
// it, protected. A channel of GlobalPlatform's, SCP03 or SCP11, is one; so
// is PIV's own, [WithSecureMessaging]. Selecting an application ends such a
// channel, so one is set up again for each transaction.
//
// The Transmitter open returns is given whole commands where the channel
// options include [WithExtendedLength], and else commands chained into
// pieces, each to be protected on its own.
func WithSecureChannel(open func(ctx context.Context, t Transmitter) (Transmitter, error)) Option {
	return func(o *options) {
		o.secure = func(ctx context.Context, c *Card, channel []ChannelOption) (*Card, error) {
			t, err := open(ctx, c.raw)
			if err != nil {
				return nil, errorf("open a secure channel: %w", err)
			}
			return &Card{ch: iso7816.NewChannel(t, channel...), app: c.app, raw: c.raw, primary: c.primary}, nil
		}
	}
}

// WithSecureMessaging has [Do], [NewSigner] and [NewDecrypter] speak to the
// card under PIV's own secure messaging, SP 800-73-5 part 2 §4, established
// in each transaction as [Card.SecureMessaging] establishes it, its CVC
// checked as opts says. Over the contactless interface, the virtual contact
// interface it opens is what lets a key the PIN guards be used: give the
// pairing code, where the card wants it, with opts.
//
// Each transaction establishes keys afresh, checking the card's CVC and the
// content signing certificate's path: give opts.Signer, read once, to spare
// reading it each time.
func WithSecureMessaging(opts SecureMessagingOptions) Option { //nolint:gocritic // options, passed once
	return func(o *options) {
		o.secure = func(ctx context.Context, c *Card, _ []ChannelOption) (*Card, error) {
			s, err := c.SecureMessaging(ctx, opts)
			if err != nil {
				return nil, err
			}
			return s.Card, nil
		}
	}
}

// WithPIN gives the PIN when the card wants it for a key: pin is called with
// the PIN to ask for, the Global PIN where the Discovery Object puts it first,
// only when the card answers that its security status is not satisfied. The
// PIN it returns is verified, cleared, and the operation tried once more. A
// key that needs no PIN, or whose PIN is already verified, never calls it; one
// whose PIN must be verified right before each use, such as the digital
// signature key's, calls it every time. ctx is the operation's: the card is
// held while pin runs, so a prompt should give up when ctx is done.
func WithPIN(pin func(ctx context.Context, ref Reference) ([]byte, error)) Option {
	return func(o *options) { o.pin = pin }
}
