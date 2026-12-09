package piv

import (
	"fmt"

	"github.com/smartcard-go/iso7816"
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

// errEmpty is ErrEmpty's type: an object that holds nothing, which matches
// iso7816.ErrFileNotFound, as a missing one does.
type errEmpty struct{}

func (errEmpty) Error() string { return "the object is empty" }

func (errEmpty) Is(target error) bool { return target == iso7816.ErrFileNotFound }
