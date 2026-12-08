package piv

import (
	"context"
	"encoding"
	"errors"
	"fmt"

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
func (c *Card) Get[T any, P dataObject[T]](ctx context.Context) (*T, error) {
	var v T
	tag := P(&v).Tag()
	return c.Read(ctx, tag, func(value []byte) (*T, error) {
		if err := P(&v).UnmarshalBinary(value); err != nil {
			return nil, err
		}
		return &v, nil
	})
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

// ErrTooLong is a data element longer than SP 800-73-5 part 1 lets it be.
var ErrTooLong = errors.New("piv: a data element longer than SP 800-73-5 allows")

// limit checks that a data element is no longer than its limit.
func limit(name string, value []byte, most int) error {
	if len(value) > most {
		return fmt.Errorf("%w: %s of %d bytes, at most %d", ErrTooLong, name, len(value), most)
	}
	return nil
}
