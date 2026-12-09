package piv

import (
	"errors"
	"fmt"

	"github.com/smartcard-go/piv/internal/wire"
)

// Reference is a key reference that VERIFY, CHANGE REFERENCE DATA or RESET
// RETRY COUNTER names: the reference data, a PIN or the PUK, a card holds.
type Reference byte

const (
	// GlobalPIN is the PIN shared by every application on the card, where the
	// Discovery Object says the card has one.
	GlobalPIN Reference = 0x00

	// ApplicationPIN is the PIV Card Application PIN, which every card has.
	ApplicationPIN Reference = 0x80

	// PUK is the PIN Unblocking Key, which resets the application PIN with
	// [Card.ResetRetryCounter].
	PUK Reference = 0x81

	// PrimaryFingerOCC and SecondaryFingerOCC are on-card biometric
	// comparison of a finger, verified with [Card.VerifyFinger] where the
	// Discovery Object says the card does it.
	PrimaryFingerOCC   Reference = 0x96
	SecondaryFingerOCC Reference = 0x97

	// PairingCodeReference is the pairing code, which, verified under secure
	// messaging, opens the virtual contact interface, part 2 §3.2.1.3.
	PairingCodeReference Reference = 0x98
)

func (r Reference) String() string {
	switch r {
	case GlobalPIN:
		return "global PIN (00)"
	case ApplicationPIN:
		return "application PIN (80)"
	case PUK:
		return "PUK (81)"
	case PrimaryFingerOCC:
		return "primary finger OCC (96)"
	case SecondaryFingerOCC:
		return "secondary finger OCC (97)"
	case PairingCodeReference:
		return "pairing code (98)"
	}
	return fmt.Sprintf("key reference %02X", byte(r))
}

// ErrReferenceData is reference data that is not as SP 800-73-5 part 2
// §2.4.3 lays it out: a PIN of 6 to 8 ASCII digits, a pairing code of
// exactly 8, or a PUK of exactly 8 bytes; or OCC data that is not 3 bytes a
// minutia, as many as the finger's BIT allows. Nothing is sent to the card.
var ErrReferenceData = errors.New("piv: reference data not as SP 800-73-5 §2.4.3 has it")

// ErrWrongReference is a reference the command does not take, such as the
// PUK to VERIFY, or a PIN to [Card.VerifyFinger]. Nothing is sent to the
// card.
var ErrWrongReference = errors.New("piv: the command does not take this reference")

const (
	minPIN    = 6
	maxPIN    = wire.PINLength
	lengthPUK = wire.PUKLength

	lengthPairingCode = 8
)

// digits reports whether b is ASCII digits alone.
func digits(b []byte) bool {
	for _, d := range b {
		if d < '0' || d > '9' {
			return false
		}
	}
	return true
}

// appendReferenceData appends value to b as the card command interface takes
// it: a PIN, application or global, padded to 8 bytes with FF; the PUK as it
// is. A value that breaks §2.4.3 is refused, and nothing is appended.
func appendReferenceData(b []byte, ref Reference, value []byte) ([]byte, error) {
	switch ref {
	case ApplicationPIN, GlobalPIN:
		if len(value) < minPIN || len(value) > maxPIN {
			return b, fmt.Errorf("%w: a PIN of %d bytes, not 6 to 8", ErrReferenceData, len(value))
		}
		if !digits(value) {
			return b, fmt.Errorf("%w: a PIN holds only the digits 0 to 9", ErrReferenceData)
		}
		b = append(b, value...)
		for range maxPIN - len(value) {
			b = append(b, wire.PINPadding)
		}
		return b, nil
	case PrimaryFingerOCC, SecondaryFingerOCC:
		return b, fmt.Errorf("%w: a finger's minutiae are not reference data of §2.4.3", ErrWrongReference)
	case PairingCodeReference:
		if len(value) != lengthPairingCode || !digits(value) {
			return b, fmt.Errorf("%w: a pairing code is exactly 8 digits", ErrReferenceData)
		}
		return append(b, value...), nil
	case PUK:
		if len(value) != lengthPUK {
			return b, fmt.Errorf("%w: a PUK of %d bytes, not 8", ErrReferenceData, len(value))
		}
		return append(b, value...), nil
	}
	return b, fmt.Errorf("%w: %v", ErrWrongReference, ref)
}
