package piv

import (
	"context"
	"crypto"
	"errors"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv/internal/wire"
)

// generalAuthenticate sends GENERAL AUTHENTICATE, SP 800-73-5 part 2 §3.2.4,
// for the key ref with the algorithm alg, and returns the template the card
// answers request with: empty where the card answers with no data, as it does
// a response it checks.
func (c *Card) generalAuthenticate[T any](ctx context.Context, alg Algorithm, ref byte, request T) (wire.AuthenticationTemplate, error) {
	data, err := tlv.Marshal(wire.Authentication[T]{Template: request})
	if err != nil {
		return wire.AuthenticationTemplate{}, err
	}
	defer clear(data)
	resp, err := c.ch.Send(ctx, iso7816.Command{INS: wire.INSGeneralAuthenticate, P1: byte(alg), P2: ref, Data: data, Ne: iso7816.MaxNe})
	if err != nil {
		return wire.AuthenticationTemplate{}, err
	}
	if len(resp.Data) == 0 {
		return wire.AuthenticationTemplate{}, nil
	}
	var answer wire.Authentication[wire.AuthenticationTemplate]
	if err := tlv.Unmarshal(resp.Data, &answer); err != nil {
		clear(resp.Data)
		return wire.AuthenticationTemplate{}, errorf("the card's answer: %w", err)
	}
	return answer.Template, nil
}

// response is the response (82) the card answered a key's request with.
func (c *Card) response(ctx context.Context, alg Algorithm, ref byte, request wire.KeyTemplate) ([]byte, error) {
	request.Response = wire.Request
	answer, err := c.generalAuthenticate(ctx, alg, ref, request)
	if err != nil {
		return nil, err
	}
	if answer.Response == nil {
		return nil, errors.New("the card's answer holds no response (7C 82)")
	}
	return answer.Response, nil
}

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

	algorithms []KeyAlgorithm // from outside the package
	generation []byte         // elements GenerateKey adds to its template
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

// WithKeyAlgorithms gives algorithms from outside the package, beside SP
// 800-78-5's, which come first: a card maker's, or a post-quantum one before
// SP 800-78 lists any. [Do], [NewSigner] and [NewDecrypter] give them to
// each Card, and [Card.Key], [Card.KeyFor] and [Card.GenerateKey] take them
// for one key. See [KeyAlgorithm].
func WithKeyAlgorithms(algorithms ...KeyAlgorithm) Option {
	return func(o *options) { o.algorithms = append(o.algorithms, algorithms...) }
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
			return &Card{ch: iso7816.NewChannel(t, channel...), app: c.app, raw: c.raw}, nil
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

// withPIN runs op and, where the card wants a PIN that WithPIN can give,
// verifies it and runs op again.
func (c *Card) withPIN(ctx context.Context, o []Option, op func() ([]byte, error)) ([]byte, error) {
	opts := optionsOf(o)
	out, err := op()
	if opts.pin == nil || !errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
		return out, err
	}
	ref, err := c.PrimaryPIN(ctx)
	if err != nil {
		return nil, err
	}
	pin, err := opts.pin(ctx, ref)
	defer clear(pin)
	if err != nil {
		return nil, errorf("the %v: %w", ref, err)
	}
	if err := c.VerifyPIN(ctx, ref, pin); err != nil {
		return nil, err
	}
	return op()
}
