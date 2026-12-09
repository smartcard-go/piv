package piv

import (
	"context"
	"crypto"
	"errors"
	"time"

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

// KeyOption is an option of an operation with a key, or of a key made with
// [NewSigner] or [NewDecrypter]. Each says which it is for; the others pass
// it over.
type KeyOption func(*options)

type options struct {
	pin     func(Reference) ([]byte, error)
	public  crypto.PublicKey
	timeout time.Duration
	channel []ChannelOption
}

func optionsOf(o []KeyOption) options {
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
func WithPublicKey(public crypto.PublicKey) KeyOption {
	return func(o *options) { o.public = public }
}

// WithTimeout bounds each operation of a key made with [NewSigner] or
// [NewDecrypter] that its caller gives no context of its own, such as a
// crypto.Signer's Sign: waiting for the card, a PIN, and the card's work
// included. Zero, the default, sets no bound.
func WithTimeout(d time.Duration) KeyOption {
	return func(o *options) { o.timeout = d }
}

// WithChannel gives [NewSigner] and [NewDecrypter] the options [Select] takes
// in each transaction, such as [WithExtendedLength].
func WithChannel(opts ...ChannelOption) KeyOption {
	return func(o *options) { o.channel = append(o.channel, opts...) }
}

// WithPIN gives the PIN when the card wants it for a key: pin is called with
// the PIN to ask for, the Global PIN where the Discovery Object puts it first,
// only when the card answers that its security status is not satisfied. The
// PIN it returns is verified, cleared, and the operation tried once more. A
// key that needs no PIN, or whose PIN is already verified, never calls it; one
// whose PIN must be verified right before each use, such as the digital
// signature key's, calls it every time.
func WithPIN(pin func(Reference) ([]byte, error)) KeyOption {
	return func(o *options) { o.pin = pin }
}

// withPIN runs op and, where the card wants a PIN that WithPIN can give,
// verifies it and runs op again.
func (c *Card) withPIN(ctx context.Context, o []KeyOption, op func() ([]byte, error)) ([]byte, error) {
	opts := optionsOf(o)
	out, err := op()
	if opts.pin == nil || !errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
		return out, err
	}
	ref, err := c.PrimaryPIN(ctx)
	if err != nil {
		return nil, err
	}
	pin, err := opts.pin(ref)
	defer clear(pin)
	if err != nil {
		return nil, errorf("the %v: %w", ref, err)
	}
	if err := c.VerifyPIN(ctx, ref, pin); err != nil {
		return nil, err
	}
	return op()
}
