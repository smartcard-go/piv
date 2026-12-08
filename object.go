package piv

import (
	"context"
	"encoding"
	"errors"
	"fmt"
	"strings"

	"github.com/smartcard-go/iso7816/tlv"
)

// DataObject is a data object of SP 800-73-5 part 1 as a Go type: it names
// its tag, and its MarshalBinary and UnmarshalBinary are its value, without
// the 53 (or 7E, 7F61) GET DATA and PUT DATA wrap it in.
type DataObject interface {
	Tag() tlv.Tag
	encoding.BinaryMarshaler
}

// dataObject is what Get reads into: a *T that is a DataObject.
type dataObject[T any] interface {
	*T
	DataObject
	encoding.BinaryUnmarshaler
}

// Get reads the data object T, one of this package's object types such as
// [KeyHistory] or [PrintedInformation]:
//
//	history, err := card.Get[piv.KeyHistory](ctx)
//
// A missing object fails with [iso7816.ErrFileNotFound], and one the card
// guards with [iso7816.ErrSecurityNotSatisfied].
//
// An object that departs from part 1 but can still be read, such as one that
// leaves a mandatory element out, is returned with an error matching
// [ErrNonconformant] that says how.
func (c *Card) Get[T any, P dataObject[T]](ctx context.Context) (*T, error) {
	var v T
	tag := P(&v).Tag()
	value, err := c.read(ctx, tag)
	if err != nil {
		return nil, err
	}
	switch err := P(&v).UnmarshalBinary(value); {
	case errors.Is(err, ErrNonconformant):
		return &v, err
	case err != nil:
		return nil, fmt.Errorf("piv: object %v: %w", tag, err)
	}
	return &v, nil
}

// Put writes v with PUT DATA, as [Card.PutObject] does: the card wants the
// administrator authenticated.
func (c *Card) Put(ctx context.Context, v DataObject) error {
	value, err := v.MarshalBinary()
	if err != nil {
		return fmt.Errorf("piv: put object %v: %w", v.Tag(), err)
	}
	return c.PutObject(ctx, v.Tag(), value)
}

// ErrNonconformant is an object that is not as SP 800-73-5 part 1 lays it
// out, such as one that leaves a mandatory element out, but that can still be
// read. [Card.Get] returns such an object with a [*NonconformantError].
var ErrNonconformant = errors.New("piv: the object is not as SP 800-73-5 part 1 has it")

// NonconformantError says how an object departs from SP 800-73-5 part 1.
type NonconformantError struct {
	Object   tlv.Tag
	Problems []string // such as "employee affiliation (02) is missing"
}

func (e *NonconformantError) Error() string {
	return fmt.Sprintf("piv: object %v is not as SP 800-73-5 part 1 has it: %s", e.Object, strings.Join(e.Problems, "; "))
}

// Is reports that e is an ErrNonconformant.
func (e *NonconformantError) Is(target error) bool { return target == ErrNonconformant }

// conformance collects how an object departs from part 1.
type conformance struct {
	object   tlv.Tag
	problems []string
}

// require notes element as missing where it is.
func (c *conformance) require(name string, element []byte) {
	if element == nil {
		c.problems = append(c.problems, name+" is missing")
	}
}

func (c *conformance) notef(format string, args ...any) {
	c.problems = append(c.problems, fmt.Sprintf(format, args...))
}

func (c *conformance) err() error {
	if len(c.problems) == 0 {
		return nil
	}
	return &NonconformantError{Object: c.object, Problems: c.problems}
}

// ErrTooLong is a data element longer than SP 800-73-5 part 1 lets it be.
var ErrTooLong = errors.New("piv: a data element longer than SP 800-73-5 allows")

// limit checks that a data element is no longer than its limit.
func limit(name string, value []byte, most int) error {
	if len(value) > most {
		return fmt.Errorf("%w: %s of %d bytes, at most %d", ErrTooLong, name, len(value), most)
	}
	return nil
}
