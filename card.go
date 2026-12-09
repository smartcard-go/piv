package piv

import (
	"context"
	"fmt"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv/internal/sm"
	"github.com/smartcard-go/piv/internal/wire"
)

// Card is the PIV application of a card, selected within one transaction.
type Card struct {
	ch      *iso7816.Channel
	app     Application
	raw     iso7816.Transmitter // the card's own, beneath any secure messaging session
	session *sm.Session         // the session ch speaks under, or nil
}

// Select selects the PIV application on the card behind t, a *pcsc.Tx or any
// other Transmitter, and reads what it reports about itself. A card without one
// fails with [iso7816.ErrFileNotFound]. The options are the Channel's: give
// [iso7816.WithExtendedLength] for a card that takes extended commands.
func Select(ctx context.Context, t iso7816.Transmitter, opts ...iso7816.Option) (*Card, error) {
	ch := iso7816.NewChannel(t, opts...)
	resp, err := ch.Send(ctx, iso7816.Select(wire.AID))
	if err != nil {
		return nil, fmt.Errorf("piv: select: %w", err)
	}
	app, err := parseApplication(resp.Data)
	if err != nil {
		return nil, err
	}
	return &Card{ch: ch, app: app, raw: t}, nil
}

// Application is what the PIV application reported when it was selected.
func (c *Card) Application() Application { return c.app }

// Channel is the channel the card is spoken to over, for commands this package
// does not send itself, such as a vendor's.
func (c *Card) Channel() *iso7816.Channel { return c.ch }

// The data objects of SP 800-73-5 part 1, table 3, for [Card.Read]. The
// certificate of each key slot is [Slot.CertificateObject]. The card releases
// those marked PIN only after the PIN is verified.
const (
	ObjectCapability            tlv.Tag = 0x5FC107 // Card Capability Container
	ObjectCHUID                 tlv.Tag = 0x5FC102 // Card Holder Unique Identifier
	ObjectFingerprints          tlv.Tag = 0x5FC103 // Cardholder Fingerprints (PIN)
	ObjectSecurityObject        tlv.Tag = 0x5FC106 // Security Object
	ObjectFacialImage           tlv.Tag = 0x5FC108 // Cardholder Facial Image (PIN)
	ObjectPrintedInformation    tlv.Tag = 0x5FC109 // Printed Information (PIN)
	ObjectDiscovery             tlv.Tag = 0x7E     // Discovery Object
	ObjectKeyHistory            tlv.Tag = 0x5FC10C // Key History Object
	ObjectIrisImages            tlv.Tag = 0x5FC121 // Cardholder Iris Images (PIN)
	ObjectBiometricGroup        tlv.Tag = 0x7F61   // Biometric Information Templates Group Template
	ObjectSecureMessagingSigner tlv.Tag = 0x5FC122 // Secure Messaging Certificate Signer
	ObjectPairingCode           tlv.Tag = 0x5FC123 // Pairing Code Reference Data Container (PIN)
)

// wrapper is the tag GET DATA answers an object in: its own for the Discovery
// Object and the BIT Group Template, 53 for every other.
func wrapper(object tlv.Tag) tlv.Tag {
	switch object {
	case ObjectDiscovery, ObjectBiometricGroup:
		return object
	}
	return wire.TagData
}

// ErrEmpty is a data object that is there but holds nothing a reader can use.
// It matches [iso7816.ErrFileNotFound], as a missing one does.
var ErrEmpty = fmt.Errorf("piv: the object is empty: %w", iso7816.ErrFileNotFound)

// Read reads a data object with GET DATA and returns what parse makes of its
// value: the contents of its 53 wrapper, or of the 7E or 7F61 that the
// Discovery Object and the BIT Group Template come in. A
// missing object fails with [iso7816.ErrFileNotFound], and one the card guards
// with [iso7816.ErrSecurityNotSatisfied]. The value aliases the card's answer.
func (c *Card) Read[T any](ctx context.Context, object tlv.Tag, parse func(value []byte) (T, error)) (T, error) {
	var zero T
	value, err := c.read(ctx, object)
	if err != nil {
		return zero, err
	}
	v, err := parse(value)
	if err != nil {
		return zero, fmt.Errorf("piv: object %v: %w", object, err)
	}
	return v, nil
}

// Object reads a data object's value as bytes: Read with no parsing.
func (c *Card) Object(ctx context.Context, object tlv.Tag) ([]byte, error) {
	return c.read(ctx, object)
}

func (c *Card) read(ctx context.Context, object tlv.Tag) ([]byte, error) {
	data, err := tlv.Marshal(wire.GetData{Tag: tagBytes(object)})
	if err != nil {
		return nil, err
	}
	cmd := iso7816.Command{INS: wire.INSGetData, P1: wire.GetDataP1, P2: wire.GetDataP2, Data: data, Ne: iso7816.MaxNe}
	resp, err := c.ch.Send(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("piv: object %v: %w", object, err)
	}
	want := wrapper(object)
	obj, _, err := tlv.Decode(resp.Data)
	switch {
	case err != nil && len(resp.Data) == 0:
		return nil, fmt.Errorf("piv: object %v: %w", object, ErrEmpty)
	case err != nil:
		return nil, fmt.Errorf("piv: object %v: %w", object, err)
	case obj.Tag != want:
		return nil, fmt.Errorf("piv: object %v: answered with tag %v, not %v", object, obj.Tag, want)
	case len(obj.Value) == 0:
		return nil, fmt.Errorf("piv: object %v: %w", object, ErrEmpty)
	}
	return obj.Value, nil
}

// tagBytes is a tag's encoding, as GET DATA names it.
func tagBytes(t tlv.Tag) []byte {
	switch {
	case t > 0xFFFFFF:
		return []byte{byte(t >> 24), byte(t >> 16), byte(t >> 8), byte(t)}
	case t > 0xFFFF:
		return []byte{byte(t >> 16), byte(t >> 8), byte(t)}
	case t > 0xFF:
		return []byte{byte(t >> 8), byte(t)}
	}
	return []byte{byte(t)}
}
