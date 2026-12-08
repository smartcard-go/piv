package piv

import (
	"errors"
	"fmt"
	"io/fs"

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
)

func (r Reference) String() string {
	switch r {
	case GlobalPIN:
		return "global PIN (00)"
	case ApplicationPIN:
		return "application PIN (80)"
	case PUK:
		return "PUK (81)"
	}
	return fmt.Sprintf("key reference %02X", byte(r))
}

// ErrReferenceData is reference data that is not as SP 800-73-5 part 2
// §2.4.3 lays it out: a PIN of 6 to 8 ASCII digits, or a PUK of exactly 8
// bytes. Nothing is sent to the card. It matches [fs.ErrInvalid].
var ErrReferenceData = fmt.Errorf("piv: reference data not as SP 800-73-5 §2.4.3 has it: %w", fs.ErrInvalid)

// errNotForThis is a reference the command does not take.
var errNotForThis = errors.New("piv: the command does not take this reference")

const (
	minPIN    = 6
	maxPIN    = wire.PINLength
	lengthPUK = wire.PUKLength
)

// appendReferenceData appends value to b as the card command interface takes
// it: a PIN, application or global, padded to 8 bytes with FF; the PUK as it
// is. A value that breaks §2.4.3 is refused, and nothing is appended.
func appendReferenceData(b []byte, ref Reference, value []byte) ([]byte, error) {
	switch ref {
	case ApplicationPIN, GlobalPIN:
		if len(value) < minPIN || len(value) > maxPIN {
			return b, fmt.Errorf("%w: a PIN of %d bytes, not 6 to 8", ErrReferenceData, len(value))
		}
		for _, d := range value {
			if d < '0' || d > '9' {
				return b, fmt.Errorf("%w: a PIN holds only the digits 0 to 9", ErrReferenceData)
			}
		}
		b = append(b, value...)
		for range maxPIN - len(value) {
			b = append(b, wire.PINPadding)
		}
		return b, nil
	case PUK:
		if len(value) != lengthPUK {
			return b, fmt.Errorf("%w: a PUK of %d bytes, not 8", ErrReferenceData, len(value))
		}
		return append(b, value...), nil
	}
	return b, fmt.Errorf("%w: %v", errNotForThis, ref)
}
