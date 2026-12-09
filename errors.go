package piv

import (
	"fmt"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"
)

// pivError is an error of this package: it says so, once, before what went
// wrong.
type pivError struct{ err error }

func (e pivError) Error() string { return "piv: " + e.err.Error() }
func (e pivError) Unwrap() error { return e.err }

// errorf is fmt.Errorf's error, said to be this package's. An error of this
// package that it wraps no longer says so itself, so that however deep the
// wrapping, the message says "piv:" once.
func errorf(format string, a ...any) error {
	for i, v := range a {
		if e, ok := v.(pivError); ok {
			a[i] = e.err
		}
	}
	return pivError{fmt.Errorf(format, a...)}
}

// emptyError is ErrEmpty's type: an object that holds nothing, which matches
// iso7816.ErrFileNotFound, as a missing one does.
type emptyError struct{}

func (emptyError) Error() string { return "the object is empty" }

func (emptyError) Is(target error) bool { return target == iso7816.ErrFileNotFound }

// The types of packages iso7816 and tlv that this package's API is made of,
// so that a program need import only this one.
type (
	// Tag is a data object's tag, such as [ObjectCHUID]: tlv.Tag.
	Tag = tlv.Tag

	// Transmitter sends a command to a card and returns its answer, status
	// word included: a *pcsc.Tx, or any other way to a card.
	Transmitter = iso7816.Transmitter

	// Status is a status word the card answered with: an error that
	// errors.As finds in what a refused command returns. Its RetriesLeft
	// says how many tries a wrong PIN leaves.
	Status = iso7816.Status //nolint:errname // iso7816's name, which this aliases

	// ChannelOption configures how [Select] speaks to the card.
	ChannelOption = iso7816.Option
)

// WithExtendedLength says the card takes extended commands, for [Select]:
// long data is sent in one command rather than chained, and a long answer
// asked for in one.
func WithExtendedLength() ChannelOption { return iso7816.WithExtendedLength() }

// The status words of ISO/IEC 7816-4 a PIV card answers a refused command
// with, as SP 800-73-5 part 2 §5 has them: errors.Is finds them in what the
// command returns.
const (
	// ErrNotFound is an object, key or application the card does not have
	// (6A82). An object that is there but empty, [ErrEmpty], matches it too.
	ErrNotFound = iso7816.ErrFileNotFound

	// ErrSecurityNotSatisfied is a command that wants the PIN verified, or
	// the administrator authenticated, first (6982).
	ErrSecurityNotSatisfied = iso7816.ErrSecurityNotSatisfied

	// ErrVerificationFailed is a wrong PIN, PUK or finger (63CX): its
	// [Status] says how many tries remain.
	ErrVerificationFailed = iso7816.ErrVerificationFailed

	// ErrAuthenticationFailed is a wrong pairing code (6300), which has no
	// retry counter.
	ErrAuthenticationFailed = iso7816.ErrAuthenticationFailed

	// ErrBlocked is a PIN, PUK or finger with no tries left, or one the card
	// will not try over the contactless interface (6983).
	ErrBlocked = iso7816.ErrAuthenticationBlocked

	// ErrReferenceDataNotFound is a PIN or key the card does not have, such
	// as a Global PIN where the Discovery Object names none (6A88).
	ErrReferenceDataNotFound = iso7816.ErrReferenceDataNotFound

	// ErrIncorrectData is a command whose data the card does not take, such
	// as a new PIN it refuses (6A80).
	ErrIncorrectData = iso7816.ErrIncorrectData

	// ErrIncorrectP1P2 is a key or algorithm the card does not have for the
	// command, such as an administration key of another algorithm (6A86).
	ErrIncorrectP1P2 = iso7816.ErrIncorrectP1P2

	// ErrNotEnoughMemory is an object too large for the card's memory
	// (6A84).
	ErrNotEnoughMemory = iso7816.ErrNotEnoughMemory
)
