package piv

import (
	"context"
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

	// Signed reports that the issuer signed the CHUID.
	Signed bool
}

// CHUID reads the card's CHUID. A card that has none fails with an error
// matching [iso7816.ErrFileNotFound].
func (c *Card) CHUID(ctx context.Context) (*CHUID, error) {
	return c.Read(ctx, ObjectCHUID, parseCHUID)
}

// parseCHUID reads the CHUID's data elements, passing over any it does not
// use, such as the buffer length, organization and DUNS that SP 800-73-5
// dropped.
func parseCHUID(value []byte) (*CHUID, error) {
	var w wire.CHUID
	if err := tlv.Unmarshal(value, &w); err != nil {
		return nil, err
	}
	c := CHUID{FASCN: slices.Clone(w.FASCN), CardUUID: w.GUID, Signed: len(w.Signature) > 0}
	if len(w.CardholderUUID) == len(c.CardholderUUID) {
		c.CardholderUUID = uuid.UUID(w.CardholderUUID)
	}
	if w.Expiry != "" {
		t, err := time.Parse(wire.ExpiryLayout, w.Expiry)
		if err != nil {
			return nil, fmt.Errorf("the expiry date %q: %w", w.Expiry, err)
		}
		c.Expiry = t
	}
	return &c, nil
}
