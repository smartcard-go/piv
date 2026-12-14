package piv

import (
	"context"
	"encoding"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// DataObject is a data object of SP 800-73-5 part 1 as a Go type: it names
// its tag, and its MarshalBinary and UnmarshalBinary are its value, without
// the 53 (or 7E, 7F61) GET DATA and PUT DATA wrap it in.
type DataObject interface {
	Tag() Tag
	encoding.BinaryMarshaler
}

// DataObjectPtr is what [Card.Get] reads into: a *T that is a [DataObject]
// and reads itself. A generic function that wraps Get constrains its pointer
// type with it, as Get does.
type DataObjectPtr[T any] interface {
	*T
	DataObject
	encoding.BinaryUnmarshaler
}

// Get reads the data object T, one of this package's object types such as
// [KeyHistory] or [PrintedInformation]:
//
//	history, err := card.Get[piv.KeyHistory](ctx)
//
// A missing object fails with [ErrNotFound], and one the card
// guards with [ErrSecurityNotSatisfied].
//
// An object that departs from part 1 but can still be read, such as one that
// leaves a mandatory element out, is returned as far as it goes, with no
// error: [Conformance] says how it departs.
func (c *Card) Get[T any, P DataObjectPtr[T]](ctx context.Context) (*T, error) {
	var v T
	tag := P(&v).Tag()
	value, err := c.Object(ctx, tag)
	if err != nil {
		return nil, err
	}
	if err := P(&v).UnmarshalBinary(value); err != nil {
		return nil, errorf("object %v: %w", tag, err)
	}
	return &v, nil
}

// Put writes v with PUT DATA, as [Card.PutObject] does: the card wants the
// administrator authenticated.
func (c *Card) Put(ctx context.Context, v DataObject) error {
	value, err := v.MarshalBinary()
	if err != nil {
		return errorf("put object %v: %w", v.Tag(), err)
	}
	return c.PutObject(ctx, v.Tag(), value)
}

// ErrNonconformant is an object that is not as SP 800-73-5 part 1 lays it
// out, such as one that leaves a mandatory element out, but that can still be
// read: what [Conformance] reports, as a [*NonconformantError].
var ErrNonconformant = errors.New("the object is not as SP 800-73-5 part 1 has it")

// NonconformantError says how an object departs from SP 800-73-5 part 1.
type NonconformantError struct {
	Object   Tag
	Problems []string // such as "missing the employee affiliation (02)"
}

func (e *NonconformantError) Error() string {
	return fmt.Sprintf("object %v is not as SP 800-73-5 part 1 has it: %s", e.Object, strings.Join(e.Problems, "; "))
}

// Is reports that e is an ErrNonconformant.
func (*NonconformantError) Is(target error) bool { return target == ErrNonconformant }

// Conformance reports how v, as its UnmarshalBinary read it, departs from
// SP 800-73-5 part 1: a [*NonconformantError] that says how, or nil for an
// object that is as part 1 has it, and for one made rather than read. What
// v's fields have become since it was read does not change it.
func Conformance(v DataObject) error {
	c, ok := v.(conformer)
	if !ok {
		return nil
	}
	err := c.nonconformance()
	if err == nil {
		return nil
	}
	return pivError{&NonconformantError{
		Object:   v.Tag(),
		Problems: slices.Clone(err.Problems),
	}}
}

// conformer is an object that says how it departs from part 1, as it was
// read.
type conformer interface {
	nonconformance() *NonconformantError
}

// conformance is how an object, as it was read, departs from part 1, for
// Conformance: an object type that checks its elements embeds it, and its
// UnmarshalBinary notes what it finds. It is zero for an object as part 1
// has it.
type conformance struct{ err *NonconformantError } //nolint:recvcheck // nonconformance's value receiver is on purpose

// require notes element as missing where it is.
func (c *conformance) require(name string, element []byte) {
	if element == nil {
		c.notef("missing %s", name)
	}
}

// notef notes how the object departs from part 1.
func (c *conformance) notef(format string, args ...any) {
	if c.err == nil {
		c.err = &NonconformantError{}
	}
	c.err.Problems = append(c.err.Problems, fmt.Sprintf(format, args...))
}

// nonconformance has a value receiver, so that an object's value reports as
// its pointer does.
func (c conformance) nonconformance() *NonconformantError { return c.err }

// noteLength notes element as longer than part 1 lets it be, as limit
// refuses to write it.
func (c *conformance) noteLength(name string, element []byte, most int) {
	if len(element) > most {
		c.notef("%s is %d bytes, at most %d", name, len(element), most)
	}
}

// ErrLength is a data element of a length SP 800-73-5 part 1 does not let it
// have: longer than its most, or not one of the sizes it is fixed at.
var ErrLength = errors.New("a data element of a length SP 800-73-5 does not allow")

// limit checks that a data element is no longer than its limit.
func limit(name string, value []byte, most int) error {
	if len(value) > most {
		return errorf("%w: %s of %d bytes, at most %d", ErrLength, name, len(value), most)
	}
	return nil
}
