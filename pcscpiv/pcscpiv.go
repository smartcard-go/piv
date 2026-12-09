// Package pcscpiv runs code on the PIV application of a card in a PC/SC
// reader: it connects to the card, holds it for one transaction, selects the
// application, and hands the [piv.Card] over.
//
//	cert, err := pcscpiv.Do(ctx, func(card *piv.Card) (*x509.Certificate, error) {
//		return card.Certificate(ctx, piv.SlotAuthentication)
//	})
//
// A program that speaks to the card some other way gives [piv.Select] a
// [piv.Transmitter] of its own, and needs none of this.
package pcscpiv

import (
	"context"
	"errors"
	"fmt"

	"github.com/smartcard-go/pcsc"

	"github.com/smartcard-go/piv"
)

// ErrNoCard is no reader holding a card with a PIV application, where [Do]
// was left to find one.
var ErrNoCard = errors.New("pcscpiv: no reader holds a card with a PIV application")

// Option configures [Do].
type Option func(*options)

type options struct {
	reader   pcsc.Reader
	channel  []piv.ChannelOption
	transmit func(piv.Transmitter) piv.Transmitter
}

// WithReader has Do use the card in reader r, rather than the first that
// has a PIV application.
func WithReader(r pcsc.Reader) Option { return func(o *options) { o.reader = r } }

// WithExtendedLength says the card and reader take extended commands, as
// [piv.WithExtendedLength] does.
func WithExtendedLength() Option {
	return func(o *options) { o.channel = append(o.channel, piv.WithExtendedLength()) }
}

// WithTransmitter has the card spoken to through wrap's Transmitter, given
// the transaction's: to trace or log each command and its answer.
func WithTransmitter(wrap func(piv.Transmitter) piv.Transmitter) Option {
	return func(o *options) { o.transmit = wrap }
}

// Do runs fn on the PIV application of a card, within one transaction, so that
// no other application changes the card meanwhile, and returns what fn does.
// The [piv.Card] is good only while fn runs.
//
// The card is the one in the reader [WithReader] names; without it, the first
// reader, as pcsc.Readers lists them, whose card has a PIV application, or
// else [ErrNoCard]. A named reader whose card has none fails with
// [piv.ErrNotFound].
func Do[T any](ctx context.Context, fn func(*piv.Card) (T, error), opts ...Option) (T, error) {
	var o options
	for _, f := range opts {
		f(&o)
	}
	if o.reader != "" {
		v, _, err := do(ctx, o.reader, &o, fn)
		return v, err
	}
	var zero T
	readers, err := pcsc.Readers()
	if errors.Is(err, pcsc.ErrNoReadersAvailable) {
		return zero, fmt.Errorf("%w: %w", ErrNoCard, err)
	}
	if err != nil {
		return zero, err
	}
	var errs []error
	for _, r := range readers {
		v, selected, err := do(ctx, r, &o, fn)
		if selected || ctx.Err() != nil {
			return v, err
		}
		errs = append(errs, err)
	}
	return zero, fmt.Errorf("%w: %w", ErrNoCard, errors.Join(errs...))
}

// do runs fn on the PIV application of the card in r, and reports whether
// it was selected: whether fn ran.
func do[T any](ctx context.Context, r pcsc.Reader, o *options, fn func(*piv.Card) (T, error)) (v T, selected bool, err error) {
	conn, err := r.Connect(ctx)
	if err != nil {
		return v, false, fmt.Errorf("pcscpiv: %s: %w", r, err)
	}
	v, err = conn.Do(ctx, func(tx *pcsc.Tx) (T, error) {
		var t piv.Transmitter = tx
		if o.transmit != nil {
			t = o.transmit(t)
		}
		card, err := piv.Select(ctx, t, o.channel...)
		if err != nil {
			var zero T
			return zero, fmt.Errorf("pcscpiv: %s: %w", r, err)
		}
		selected = true
		return fn(card)
	})
	return v, selected, errors.Join(err, conn.Close())
}
