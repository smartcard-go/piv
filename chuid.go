package piv

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
	"uuid"

	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv/internal/wire"
)

// CHUID is the card holder unique identifier: what names the card and when it
// expires. Its issuer's signature is not checked here.
type CHUID struct {
	// FASCN is the Federal Agency Smart Credential Number, as the card stores
	// it: 25 bytes of BCD with parity.
	FASCN []byte

	// CardUUID is the GUID that names the card.
	CardUUID uuid.UUID

	// CardholderUUID names the holder, where the card has one: SP 800-73-5
	// added it.
	CardholderUUID uuid.UUID

	// Expiry is the date the card expires on.
	Expiry time.Time

	// Signature is the issuer's asymmetric signature, a CMS SignedData,
	// SP 800-73-5 part 1 §3.1.2.1; nil where the CHUID is not signed.
	Signature []byte

	// Raw is the CHUID's value as it was read, or as [CHUID.Signed] made
	// it: what its signature signs, any elements SP 800-73-5 dropped
	// included. [CHUID.MarshalBinary] writes the fields, not Raw; to write
	// a CHUID as it was read, put Raw with [Card.PutObject].
	// [CHUID.VerifySignature] checks Raw, and that the fields are its.
	Raw []byte

	conformed // how it departs from part 1, as it was read
}

// CHUID reads the card's CHUID: Get[CHUID]. A card that has none fails with
// an error matching [iso7816.ErrFileNotFound].
func (c *Card) CHUID(ctx context.Context) (*CHUID, error) {
	return c.Get[CHUID](ctx)
}

// Tag is the CHUID's.
func (CHUID) Tag() tlv.Tag { return ObjectCHUID }

// MarshalBinary writes the CHUID's data elements, SP 800-73-5 part 1 table
// 10. A CHUID without a FASC-N gets 25 bytes of zeros, since the element is
// mandatory; one without an expiry date fails.
func (c CHUID) MarshalBinary() ([]byte, error) { //nolint:gocritic // a value receiver, so that a value is a DataObject
	fascn := c.FASCN
	if len(fascn) == 0 {
		fascn = make([]byte, lengthFASCN)
	}
	if len(fascn) != lengthFASCN {
		return nil, fmt.Errorf("%w: a FASC-N of %d bytes, not %d", ErrLength, len(fascn), lengthFASCN)
	}
	if c.Expiry.IsZero() {
		return nil, errors.New("piv: a CHUID without its expiration date")
	}
	w := wire.CHUID{
		FASCN:          fascn,
		GUID:           c.CardUUID,
		Expiry:         c.Expiry.Format(wire.ExpiryLayout),
		Signature:      orEmpty(c.Signature),
		ErrorDetection: empty,
	}
	if c.CardholderUUID != (uuid.UUID{}) {
		w.CardholderUUID = c.CardholderUUID[:]
	}
	return tlv.Marshal(w)
}

// lengthFASCN is the FASC-N's, table 10.
const lengthFASCN = 25

// UnmarshalBinary reads the CHUID's data elements, passing over any it does
// not use, such as the buffer length, organization and DUNS that SP 800-73-5
// dropped. One that leaves a mandatory element out, or holds an expiry date
// that is not YYYYMMDD, is read as far as it goes, and [Conformance] says
// how.
func (c *CHUID) UnmarshalBinary(value []byte) error {
	ch, err := parseCHUID(value)
	if err != nil {
		return err
	}
	*c = *ch
	c.Raw = append([]byte(nil), value...)
	return nil
}

func parseCHUID(value []byte) (*CHUID, error) {
	var w wire.CHUID
	if err := tlv.Unmarshal(value, &w); err != nil {
		return nil, err
	}
	c := CHUID{FASCN: slices.Clone(w.FASCN), CardUUID: w.GUID, Signature: clone(w.Signature)}
	if len(w.CardholderUUID) == len(c.CardholderUUID) {
		c.CardholderUUID = uuid.UUID(w.CardholderUUID)
	}
	check := conformance{object: ObjectCHUID}
	check.require("the FASC-N (30)", w.FASCN)
	if w.FASCN != nil && len(w.FASCN) != lengthFASCN {
		check.notef("the FASC-N (30) is %d bytes, not %d", len(w.FASCN), lengthFASCN)
	}
	if w.Expiry == "" {
		check.notef("the expiration date (35) is missing")
	} else if t, err := time.Parse(wire.ExpiryLayout, w.Expiry); err != nil {
		check.notef("the expiration date (35) %q is not YYYYMMDD", w.Expiry)
	} else {
		c.Expiry = t
	}
	check.require("the issuer asymmetric signature (3E)", w.Signature)
	c.conformed = check.result()
	return &c, nil
}
