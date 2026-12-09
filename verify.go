package piv

import (
	"context"
	"errors"

	"github.com/smartcard-go/iso7816"

	"github.com/smartcard-go/piv/biometric"
	"github.com/smartcard-go/piv/internal/wire"
)

// VerifyPIN presents a PIN, or the pairing code, to the card with VERIFY, as
// SP 800-73-5 part 2 §3.2.1 has it. value is the PIN's digits, which VerifyPIN pads; it is
// the caller's to clear, and the padded copy is cleared once sent.
//
// The pairing code is verified under secure messaging, on a
// [SecureSession]'s Card: it opens the virtual contact interface, over which
// the PIN can be verified and the keys used contactless. A wrong pairing code
// fails with an error matching [ErrAuthenticationFailed], 6300: it
// has no retry counter.
//
// A wrong PIN fails with an error matching [ErrVerificationFailed],
// whose [Status.RetriesLeft] says how many tries remain; a blocked one,
// or one the card will not try over the contactless interface, with
// [ErrBlocked]; and a reference the card does not have,
// such as a Global PIN where the Discovery Object names none, with
// [ErrReferenceDataNotFound].
func (c *Card) VerifyPIN(ctx context.Context, ref Reference, value []byte) error {
	if ref == PUK {
		return errorf("%w: VERIFY does not take the PUK", ErrWrongReference)
	}
	data, err := appendReferenceData(make([]byte, 0, maxPIN), ref, value)
	if err != nil {
		return err
	}
	defer clear(data)
	if _, err := c.ch.Send(ctx, iso7816.Command{INS: wire.INSVerify, P2: byte(ref), Data: data}); err != nil {
		return errorf("verify %v: %w", ref, err)
	}
	return nil
}

// VerificationStatus is what VERIFY without data reports of a reference.
type VerificationStatus struct {
	// Verified reports that the reference's security status is set: it need
	// not be verified again.
	Verified bool

	// Retries is the number of tries left before the reference blocks, or
	// -1 where the card does not say, as it does not of a verified one.
	Retries int

	// Blocked reports that no tries are left.
	Blocked bool
}

// VerificationStatus asks the card whether ref is verified and, if not, how
// many tries remain, with VERIFY and no data. It presents no PIN and costs no
// try.
func (c *Card) VerificationStatus(ctx context.Context, ref Reference) (VerificationStatus, error) {
	_, err := c.ch.Send(ctx, iso7816.Command{INS: wire.INSVerify, P2: byte(ref)})
	if err == nil {
		return VerificationStatus{Verified: true, Retries: -1}, nil
	}
	if s, ok := VerificationStatusOf(err); ok {
		return s, nil
	}
	return VerificationStatus{}, errorf("status of %v: %w", ref, err)
}

// VerificationStatusOf is what err says of a reference the card refused, from
// [Card.VerifyPIN], [Card.VerifyFinger], or an operation given a PIN with
// [WithPIN]: the tries left where the value was wrong, or that the reference
// is blocked. ok is false where err is not such a refusal.
func VerificationStatusOf(err error) (s VerificationStatus, ok bool) {
	if errors.Is(err, ErrBlocked) {
		return VerificationStatus{Blocked: true}, true
	}
	status, ok := errors.AsType[Status](err)
	if !ok {
		return VerificationStatus{}, false
	}
	n, failed := status.RetriesLeft()
	if !failed {
		return VerificationStatus{}, false
	}
	return VerificationStatus{Retries: n, Blocked: n == 0}, true
}

// ResetSecurityStatus sets ref's security status to false, with VERIFY and P1
// FF: the PIN must be presented again before what it guards can be used. The
// retry counter is unchanged.
func (c *Card) ResetSecurityStatus(ctx context.Context, ref Reference) error {
	if _, err := c.ch.Send(ctx, iso7816.Command{INS: wire.INSVerify, P1: wire.VerifyResetStatus, P2: byte(ref)}); err != nil {
		return errorf("reset the security status of %v: %w", ref, err)
	}
	return nil
}

// ChangePIN replaces the PIN ref, [ApplicationPIN] or [GlobalPIN], given its
// current value, with CHANGE REFERENCE DATA, as SP 800-73-5 part 2 §3.2.2
// has it. A wrong current PIN fails as [Card.VerifyPIN] does, and costs a
// try; a new PIN the card does not accept, with [ErrIncorrectData], and
// costs none. Both are the caller's to clear.
func (c *Card) ChangePIN(ctx context.Context, ref Reference, current, next []byte) error {
	if ref != ApplicationPIN && ref != GlobalPIN {
		return errorf("%w: %v is not a PIN; ChangePUK changes the PUK", ErrWrongReference, ref)
	}
	return c.changeReferenceData(ctx, ref, current, next)
}

// ChangePUK replaces the PUK, given its current value, as [Card.ChangePIN]
// replaces a PIN. A PUK is 8 bytes of any value.
func (c *Card) ChangePUK(ctx context.Context, current, next []byte) error {
	return c.changeReferenceData(ctx, PUK, current, next)
}

// changeReferenceData sends CHANGE REFERENCE DATA for ref.
func (c *Card) changeReferenceData(ctx context.Context, ref Reference, current, next []byte) error {
	data, err := appendReferenceData(make([]byte, 0, 2*maxPIN), ref, current)
	if err == nil {
		data, err = appendReferenceData(data, ref, next)
	}
	defer clear(data)
	if err != nil {
		return err
	}
	if _, err := c.ch.Send(ctx, iso7816.Command{INS: wire.INSChangeReference, P2: byte(ref), Data: data}); err != nil {
		return errorf("change %v: %w", ref, err)
	}
	return nil
}

// UnblockPIN unblocks the application PIN with the PUK and sets it to
// newPIN, with RESET RETRY COUNTER, as SP 800-73-5 part 2 §3.2.3 has it. A wrong PUK fails with an error
// matching [ErrVerificationFailed] and costs one of the PUK's tries.
// The PIN's security status is unchanged: verify the new PIN to use it.
func (c *Card) UnblockPIN(ctx context.Context, puk, newPIN []byte) error {
	data, err := appendReferenceData(make([]byte, 0, lengthPUK+maxPIN), PUK, puk)
	if err == nil {
		data, err = appendReferenceData(data, ApplicationPIN, newPIN)
	}
	defer clear(data)
	if err != nil {
		return err
	}
	if _, err := c.ch.Send(ctx, iso7816.Command{INS: wire.INSResetRetryCounter, P2: byte(ApplicationPIN), Data: data}); err != nil {
		return errorf("reset the retry counter of %v: %w", ApplicationPIN, err)
	}
	return nil
}

// PrimaryPIN is the PIN to ask the cardholder for: the Global PIN where the
// Discovery Object says the card has one and puts it first, else the
// application PIN, which every card has. The Card reads the Discovery Object
// once, and again only after it puts a new one.
func (c *Card) PrimaryPIN(ctx context.Context) (Reference, error) {
	if c.primary.known {
		return c.primary.ref, nil
	}
	d, err := c.Discovery(ctx)
	switch {
	case errors.Is(err, ErrNotFound):
		c.primary.ref = ApplicationPIN
	case err != nil:
		return 0, err
	case d.GlobalPIN && d.GlobalPINPrimary:
		c.primary.ref = GlobalPIN
	default:
		c.primary.ref = ApplicationPIN
	}
	c.primary.known = true
	return c.primary.ref, nil
}

// primaryPIN is the PIN PrimaryPIN found, once it has: kept by a Card, by
// the Cards secure messaging makes of it, and by a Signer from one
// transaction to the next, until the card is reset.
type primaryPIN struct {
	ref   Reference
	known bool
}

// withPIN runs op and, where the card wants a PIN that WithPIN can give,
// verifies it and runs op again.
func (c *Card) withPIN(ctx context.Context, o []Option, op func() ([]byte, error)) ([]byte, error) {
	opts := optionsOf(o)
	out, err := op()
	if opts.pin == nil || !errors.Is(err, ErrSecurityNotSatisfied) {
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

// VerifyFinger presents a finger's minutiae for on-card comparison with
// reference ref, [PrimaryFingerOCC] or [SecondaryFingerOCC], part 2
// §3.2.1.2: the authentication data of SP 800-76-2 §5.5.2, 3 bytes a
// minutia, as many as the finger's BIT, in the BIT Group Template, allows.
// The card compares it to the finger it holds. A finger that does not match
// fails as a wrong PIN does, with [ErrVerificationFailed].
//
// Over the contactless interface the card takes it under secure messaging
// alone, on a [SecureSession]'s Card.
func (c *Card) VerifyFinger(ctx context.Context, ref Reference, minutiae []byte) error {
	if ref != PrimaryFingerOCC && ref != SecondaryFingerOCC {
		return errorf("%w: %v is not a finger", ErrWrongReference, ref)
	}
	bit, err := c.fingerBIT(ctx, ref)
	if err != nil {
		return err
	}
	n := len(minutiae) / biometric.CompactMinutiaLength
	if len(minutiae) == 0 || len(minutiae)%biometric.CompactMinutiaLength != 0 {
		return errorf("%w: OCC data of %d bytes, not 3 a minutia", ErrReferenceData, len(minutiae))
	}
	if p := bit.Header.Parameters; p != nil && p.Minutiae != [2]byte{} && (n < int(p.Minutiae[0]) || n > int(p.Minutiae[1])) {
		return errorf("%w: %d minutiae, where the BIT takes %d to %d", ErrReferenceData, n, p.Minutiae[0], p.Minutiae[1])
	}
	if _, err := c.ch.Send(ctx, iso7816.Command{INS: wire.INSVerify, P2: byte(ref), Data: minutiae}); err != nil {
		return errorf("verify %v: %w", ref, err)
	}
	return nil
}

// fingerBIT is the BIT of on-card comparison with ref.
func (c *Card) fingerBIT(ctx context.Context, ref Reference) (*biometric.BIT, error) {
	group, err := c.Get[BiometricGroup](ctx)
	if err != nil {
		return nil, errorf("verify %v: the BIT Group Template: %w", ref, err)
	}
	for _, value := range group.BITs {
		if bit, err := biometric.ParseBIT(value); err == nil && bit.Reference == byte(ref) {
			return bit, nil
		}
	}
	return nil, errorf("verify %v: the BIT Group Template has no BIT for it: %w", ref, ErrReferenceDataNotFound)
}
