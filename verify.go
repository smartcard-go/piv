package piv

import (
	"context"
	"errors"
	"fmt"

	"github.com/smartcard-go/iso7816"

	"github.com/smartcard-go/piv/biometric"
	"github.com/smartcard-go/piv/internal/wire"
)

// Verify presents a PIN, or the pairing code, to the card, as SP 800-73-5
// part 2 §3.2.1 has it. value is the PIN's digits, which Verify pads; it is
// the caller's to clear, and the padded copy is cleared once sent.
//
// The pairing code is verified under secure messaging, on a
// [SecureSession]'s Card: it opens the virtual contact interface, over which
// the PIN can be verified and the keys used contactless. A wrong pairing code
// fails with an error matching [iso7816.ErrAuthenticationFailed], 6300: it
// has no retry counter.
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
	if _, err := c.ch.Send(ctx, iso7816.Command{INS: wire.INSVerify, P2: byte(ref), Data: data}); err != nil {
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
	_, err := c.ch.Send(ctx, iso7816.Command{INS: wire.INSVerify, P2: byte(ref)})
	if err == nil {
		return VerificationStatus{Verified: true, Retries: -1}, nil
	}
	if s, ok := RefusalOf(err); ok {
		return s, nil
	}
	return VerificationStatus{}, fmt.Errorf("piv: status of %v: %w", ref, err)
}

// RefusalOf is what err says of a reference the card refused, from
// [Card.Verify], [Card.VerifyFinger], or an operation given a PIN with
// [WithPIN]: the tries left where the value was wrong, or that the reference
// is blocked. ok is false where err is not such a refusal.
func RefusalOf(err error) (s VerificationStatus, ok bool) {
	if errors.Is(err, iso7816.ErrAuthenticationBlocked) {
		return VerificationStatus{Blocked: true}, true
	}
	status, isStatus := errors.AsType[iso7816.Status](err)
	n, failed := status.RetriesLeft()
	if !isStatus || !failed {
		return VerificationStatus{}, false
	}
	return VerificationStatus{Retries: n, Blocked: n == 0}, true
}

// ResetSecurityStatus sets ref's security status to false, with VERIFY and P1
// FF: the PIN must be presented again before what it guards can be used. The
// retry counter is unchanged.
func (c *Card) ResetSecurityStatus(ctx context.Context, ref Reference) error {
	if _, err := c.ch.Send(ctx, iso7816.Command{INS: wire.INSVerify, P1: wire.VerifyResetStatus, P2: byte(ref)}); err != nil {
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
	if _, err := c.ch.Send(ctx, iso7816.Command{INS: wire.INSChangeReference, P2: byte(ref), Data: data}); err != nil {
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
	if _, err := c.ch.Send(ctx, iso7816.Command{INS: wire.INSResetRetryCounter, P2: byte(ApplicationPIN), Data: data}); err != nil {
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

// VerifyFinger presents a finger's minutiae for on-card comparison with
// reference ref, [PrimaryFingerOCC] or [SecondaryFingerOCC], part 2
// §3.2.1.2: the authentication data of SP 800-76-2 §5.5.2, 3 bytes a
// minutia, as many as the finger's BIT, in the BIT Group Template, allows.
// The card compares it to the finger it holds. A finger that does not match
// fails as a wrong PIN does, with [iso7816.ErrVerificationFailed].
//
// Over the contactless interface the card takes it under secure messaging
// alone, on a [SecureSession]'s Card.
func (c *Card) VerifyFinger(ctx context.Context, ref Reference, minutiae []byte) error {
	if ref != PrimaryFingerOCC && ref != SecondaryFingerOCC {
		return fmt.Errorf("%w: %v is not a finger", errNotForThis, ref)
	}
	bit, err := c.fingerBIT(ctx, ref)
	if err != nil {
		return err
	}
	n := len(minutiae) / biometric.CompactMinutiaLength
	if len(minutiae) == 0 || len(minutiae)%biometric.CompactMinutiaLength != 0 {
		return fmt.Errorf("%w: OCC data of %d bytes, not 3 a minutia", ErrReferenceData, len(minutiae))
	}
	if p := bit.Header.Parameters; p != nil && p.Minutiae != [2]byte{} && (n < int(p.Minutiae[0]) || n > int(p.Minutiae[1])) {
		return fmt.Errorf("%w: %d minutiae, where the BIT takes %d to %d", ErrReferenceData, n, p.Minutiae[0], p.Minutiae[1])
	}
	if _, err := c.ch.Send(ctx, iso7816.Command{INS: wire.INSVerify, P2: byte(ref), Data: minutiae}); err != nil {
		return fmt.Errorf("piv: verify %v: %w", ref, err)
	}
	return nil
}

// fingerBIT is the BIT of on-card comparison with ref.
func (c *Card) fingerBIT(ctx context.Context, ref Reference) (*biometric.BIT, error) {
	group, err := c.Get[BiometricGroup](ctx)
	if err != nil && !errors.Is(err, ErrNonconformant) {
		return nil, fmt.Errorf("piv: verify %v: the BIT Group Template: %w", ref, err)
	}
	for _, value := range group.BITs {
		if bit, err := biometric.ParseBIT(value); err == nil && bit.Reference == byte(ref) {
			return bit, nil
		}
	}
	return nil, fmt.Errorf("piv: verify %v: the BIT Group Template has no BIT for it: %w", ref, iso7816.ErrReferenceDataNotFound)
}
