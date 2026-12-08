package piv

import (
	"context"
	"errors"
	"fmt"

	"github.com/smartcard-go/iso7816"
)

const (
	insVerify            = 0x20
	insChangeReference   = 0x24
	insResetRetryCounter = 0x2C

	// resetStatus is VERIFY's P1 that resets a reference's security status.
	resetStatus = 0xFF
)

// Verify presents a PIN to the card, as SP 800-73-5 part 2 §3.2.1 has it.
// value is the PIN's digits, which Verify pads; it is the caller's to clear,
// and the padded copy is cleared once sent.
//
// A wrong PIN fails with an error matching [iso7816.ErrVerificationFailed],
// whose [iso7816.Status.RetriesLeft] says how many tries remain; a blocked one,
// or one the card will not try over the contactless interface, with
// [iso7816.ErrAuthenticationBlocked]; and a reference the card does not have,
// such as a Global PIN where the Discovery Object names none, with
// [iso7816.ErrReferenceDataNotFound].
func (c *Card) Verify(ctx context.Context, ref Reference, value []byte) error {
	if ref == PUK {
		return fmt.Errorf("%w: VERIFY does not take the PUK", errNotForThis)
	}
	data, err := appendReferenceData(make([]byte, 0, maxPIN), ref, value)
	if err != nil {
		return err
	}
	defer clear(data)
	if _, err := c.ch.Send(ctx, iso7816.Command{INS: insVerify, P2: byte(ref), Data: data}); err != nil {
		return fmt.Errorf("piv: verify %v: %w", ref, err)
	}
	return nil
}

// VerificationStatus is what VERIFY without data reports of a reference.
type VerificationStatus struct {
	// Verified reports that the reference's security status is set: it need
	// not be verified again.
	Verified bool

	// Retries is the number of tries left before the reference blocks, where
	// the card says: it does not when the reference is verified.
	Retries int

	// Blocked reports that no tries are left.
	Blocked bool
}

// VerificationStatus asks the card whether ref is verified and, if not, how
// many tries remain, with VERIFY and no data. It presents no PIN and costs no
// try.
func (c *Card) VerificationStatus(ctx context.Context, ref Reference) (VerificationStatus, error) {
	_, err := c.ch.Send(ctx, iso7816.Command{INS: insVerify, P2: byte(ref)})
	if err == nil {
		return VerificationStatus{Verified: true, Retries: -1}, nil
	}
	if errors.Is(err, iso7816.ErrAuthenticationBlocked) {
		return VerificationStatus{Blocked: true}, nil
	}
	if s, ok := errors.AsType[iso7816.Status](err); ok {
		if n, failed := s.RetriesLeft(); failed {
			return VerificationStatus{Retries: n, Blocked: n == 0}, nil
		}
	}
	return VerificationStatus{}, fmt.Errorf("piv: status of %v: %w", ref, err)
}

// ResetSecurityStatus sets ref's security status to false, with VERIFY and P1
// FF: the PIN must be presented again before what it guards can be used. The
// retry counter is unchanged.
func (c *Card) ResetSecurityStatus(ctx context.Context, ref Reference) error {
	if _, err := c.ch.Send(ctx, iso7816.Command{INS: insVerify, P1: resetStatus, P2: byte(ref)}); err != nil {
		return fmt.Errorf("piv: reset the security status of %v: %w", ref, err)
	}
	return nil
}

// ChangeReferenceData replaces a PIN or the PUK, given its current value, as
// SP 800-73-5 part 2 §3.2.2 has it. A wrong current value fails as [Card.Verify]
// does, and costs a try; a new value the card does not accept, as
// [iso7816.ErrIncorrectData], and costs none.
func (c *Card) ChangeReferenceData(ctx context.Context, ref Reference, current, next []byte) error {
	data, err := appendReferenceData(make([]byte, 0, 2*maxPIN), ref, current)
	if err == nil {
		data, err = appendReferenceData(data, ref, next)
	}
	defer clear(data)
	if err != nil {
		return err
	}
	if _, err := c.ch.Send(ctx, iso7816.Command{INS: insChangeReference, P2: byte(ref), Data: data}); err != nil {
		return fmt.Errorf("piv: change %v: %w", ref, err)
	}
	return nil
}

// ResetRetryCounter unblocks the application PIN with the PUK and sets it to
// newPIN, as SP 800-73-5 part 2 §3.2.3 has it. A wrong PUK fails with an error
// matching [iso7816.ErrVerificationFailed] and costs one of the PUK's tries.
// The PIN's security status is unchanged: verify the new PIN to use it.
func (c *Card) ResetRetryCounter(ctx context.Context, puk, newPIN []byte) error {
	data, err := appendReferenceData(make([]byte, 0, lengthPUK+maxPIN), PUK, puk)
	if err == nil {
		data, err = appendReferenceData(data, ApplicationPIN, newPIN)
	}
	defer clear(data)
	if err != nil {
		return err
	}
	if _, err := c.ch.Send(ctx, iso7816.Command{INS: insResetRetryCounter, P2: byte(ApplicationPIN), Data: data}); err != nil {
		return fmt.Errorf("piv: reset the retry counter of %v: %w", ApplicationPIN, err)
	}
	return nil
}

// PrimaryPIN is the PIN to ask the cardholder for: the Global PIN where the
// Discovery Object says the card has one and puts it first, else the
// application PIN, which every card has.
func (c *Card) PrimaryPIN(ctx context.Context) (Reference, error) {
	d, err := c.Discovery(ctx)
	switch {
	case errors.Is(err, iso7816.ErrFileNotFound):
		return ApplicationPIN, nil
	case err != nil:
		return 0, err
	case d.GlobalPIN && d.GlobalPINPrimary:
		return GlobalPIN, nil
	}
	return ApplicationPIN, nil
}
