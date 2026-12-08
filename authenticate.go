package piv

import (
	"context"
	"errors"
	"fmt"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv/internal/wire"
)

// generalAuthenticate sends GENERAL AUTHENTICATE, SP 800-73-5 part 2 §3.2.4,
// for the key ref with the algorithm alg, and returns the response (82) the
// card answers request with. request asks for the response with
// [wire.Request].
func (c *Card) generalAuthenticate(ctx context.Context, alg Algorithm, ref byte, request wire.AuthenticationTemplate) ([]byte, error) {
	data, err := tlv.Marshal(wire.Authentication{Template: request})
	if err != nil {
		return nil, err
	}
	defer clear(data)
	resp, err := c.ch.Send(ctx, iso7816.Command{INS: wire.INSGeneralAuthenticate, P1: byte(alg), P2: ref, Data: data, Ne: iso7816.MaxNe})
	if err != nil {
		return nil, err
	}
	var answer wire.Authentication
	if err := tlv.Unmarshal(resp.Data, &answer); err != nil || answer.Template.Response == nil {
		clear(resp.Data)
		return nil, errors.New("the card's answer holds no response (7C 82)")
	}
	return answer.Template.Response, nil
}

// Option is an option of an operation with a key.
type Option func(*options)

type options struct {
	pin func(Reference) ([]byte, error)
}

// WithPIN gives the PIN when the card wants it for a key: pin is called with
// the PIN to ask for, the Global PIN where the Discovery Object puts it first,
// only when the card answers that its security status is not satisfied. The
// PIN it returns is verified, cleared, and the operation tried once more. A
// key that needs no PIN, or whose PIN is already verified, never calls it; one
// whose PIN must be verified right before each use, such as the digital
// signature key's, calls it every time.
func WithPIN(pin func(Reference) ([]byte, error)) Option {
	return func(o *options) { o.pin = pin }
}

// withPIN runs op and, where the card wants a PIN that WithPIN can give,
// verifies it and runs op again.
func (c *Card) withPIN(ctx context.Context, o []Option, op func() ([]byte, error)) ([]byte, error) {
	var opts options
	for _, f := range o {
		f(&opts)
	}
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
		return nil, fmt.Errorf("piv: the %v: %w", ref, err)
	}
	if err := c.Verify(ctx, ref, pin); err != nil {
		return nil, err
	}
	return op()
}
