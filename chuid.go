package piv

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
	"uuid"

	"github.com/smartcard-go/iso7816/tlv"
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

	// Signed reports that the issuer signed the CHUID.
	Signed bool
}

// CHUID reads the card's CHUID. A card that has none fails with an error
// matching [iso7816.ErrFileNotFound].
func (c *Card) CHUID(ctx context.Context) (*CHUID, error) {
	return c.Read(ctx, ObjectCHUID, parseCHUID)
}

// parseCHUID reads the CHUID's data elements: FASC-N 30, GUID 34, expiry 35,
// Cardholder UUID 36 and signature 3E, passing over any other, such as the
// buffer length, organization and DUNS that SP 800-73-5 dropped.
func parseCHUID(value []byte) (*CHUID, error) {
	var c CHUID
	var haveGUID bool
	for obj, err := range tlv.All(value) {
		if err != nil {
			return nil, err
		}
		switch obj.Tag {
		case 0x30:
			c.FASCN = slices.Clone(obj.Value)
		case 0x34:
			if len(obj.Value) != len(c.CardUUID) {
				return nil, fmt.Errorf("a GUID of %d bytes", len(obj.Value))
			}
			copy(c.CardUUID[:], obj.Value)
			haveGUID = true
		case 0x35:
			t, err := time.Parse("20060102", string(obj.Value))
			if err != nil {
				return nil, fmt.Errorf("the expiry date %q: %w", obj.Value, err)
			}
			c.Expiry = t
		case 0x36:
			if len(obj.Value) == len(c.CardholderUUID) {
				copy(c.CardholderUUID[:], obj.Value)
			}
		case 0x3E:
			c.Signed = len(obj.Value) > 0
		}
	}
	if !haveGUID {
		return nil, errNoGUID
	}
	return &c, nil
}

var errNoGUID = errors.New("no GUID")
