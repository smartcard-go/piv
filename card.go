package piv

import (
	"bytes"
	"context"
	"slices"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv/internal/sm"
	"github.com/smartcard-go/piv/internal/wire"
)

// Card is the PIV application of a card, selected within one transaction.
// It is not safe for concurrent use: the card answers one command at a time,
// and a Card remembers what it has read, such as which PIN comes first.
type Card struct {
	ch      *iso7816.Channel
	chOpts  []ChannelOption // options passed to Select, preserved when re-establishing secure messaging
	app     Application
	raw     iso7816.Transmitter // the card's own, beneath any secure messaging session
	session *sm.Session         // the session ch speaks under, or nil

	primary *primaryPIN     // which PIN comes first, shared by the Cards that speak to one card
	pin     PINPrompt       // asks for the PIN a key wants, or nil
	keyAlgs []*KeyAlgorithm // custom key algorithms scoped to this card
}

// Select selects the PIV application on the card behind t, a *pcsc.Tx or any
// other Transmitter, and reads what it reports about itself. A card without one
// fails with [ErrNotFound]. The options are the Channel's: give
// [WithExtendedLength] for a card that takes extended commands.
func Select(ctx context.Context, t Transmitter, opts ...ChannelOption) (*Card, error) {
	ch := iso7816.NewChannel(t, opts...)
	resp, err := ch.Send(ctx, iso7816.Select(wire.AID))
	if err != nil {
		return nil, errorf("select: %w", err)
	}
	app, err := parseApplication(resp.Data)
	if err != nil {
		return nil, err
	}
	return &Card{ch: ch, chOpts: slices.Clone(opts), app: app, raw: t, primary: &primaryPIN{}}, nil
}

// Application is what the PIV application reported when it was selected.
func (c *Card) Application() Application {
	app := c.app
	app.AID, app.Algorithms = bytes.Clone(app.AID), slices.Clone(app.Algorithms)
	return app
}

// SetPINPrompt has the Card ask pin for the PIN where a key's operation
// wants one, rather than fail with [ErrSecurityNotSatisfied]: see
// [PINPrompt]. Nil asks for none.
func (c *Card) SetPINPrompt(pin PINPrompt) { c.pin = pin }

// AddKeyAlgorithm registers a custom key algorithm for this Card alone,
// without touching the global registry. It takes precedence over
// [RegisterKeyAlgorithm] for this Card and any [SecureSession] opened from it.
// It fails if a is one of SP 800-78-5's algorithms, lacks Owns or
// ParsePublicKey, or duplicates an identifier already added to c.
func (c *Card) AddKeyAlgorithm(a KeyAlgorithm) error {
	if err := validateKeyAlgorithm(a); err != nil {
		return err
	}
	if slices.ContainsFunc(c.keyAlgs, func(r *KeyAlgorithm) bool { return r.ID == a.ID }) {
		return errorf("key algorithm %v already added to card", a.ID)
	}
	c.keyAlgs = append(c.keyAlgs, &a)
	return nil
}

// Channel is the channel the card is spoken to over, for commands this package
// does not send itself, such as a vendor's.
func (c *Card) Channel() *iso7816.Channel { return c.ch }

// WithTransmitter returns a copy of c that sends all subsequent APDUs through
// t (for example a GlobalPlatform SCP03 or SCP11 session established after
// selecting the PIV application), preserving the selected Application metadata,
// primary PIN cache, PIN prompt, and scoped key algorithms without re-sending
// SELECT.
func (c *Card) WithTransmitter(t Transmitter) *Card {
	cp := *c
	cp.ch = iso7816.NewChannel(t, c.chOpts...)
	return &cp
}

// The data objects of SP 800-73-5 part 1, table 3, for [Card.Object]. The
// certificate of each key slot is [Slot.CertificateObject]. The card releases
// those marked PIN only after the PIN is verified.
const (
	ObjectCapability            Tag = 0x5FC107 // Card Capability Container
	ObjectCHUID                 Tag = 0x5FC102 // Card Holder Unique Identifier
	ObjectFingerprints          Tag = 0x5FC103 // Cardholder Fingerprints (PIN)
	ObjectSecurityObject        Tag = 0x5FC106 // Security Object
	ObjectFacialImage           Tag = 0x5FC108 // Cardholder Facial Image (PIN)
	ObjectPrintedInformation    Tag = 0x5FC109 // Printed Information (PIN)
	ObjectDiscovery             Tag = 0x7E     // Discovery Object
	ObjectKeyHistory            Tag = 0x5FC10C // Key History Object
	ObjectIrisImages            Tag = 0x5FC121 // Cardholder Iris Images (PIN)
	ObjectBiometricGroup        Tag = 0x7F61   // Biometric Information Templates Group Template
	ObjectSecureMessagingSigner Tag = 0x5FC122 // Secure Messaging Certificate Signer
	ObjectPairingCode           Tag = 0x5FC123 // Pairing Code Reference Data Container (PIN)
)

// wrapper is the tag GET DATA answers an object in: its own for the Discovery
// Object and the BIT Group Template, 53 for every other.
func wrapper(object Tag) Tag {
	switch object {
	case ObjectDiscovery, ObjectBiometricGroup:
		return object
	}
	return wire.TagData
}

// ErrEmpty is a data object that is there but holds nothing a reader can use.
// It matches [ErrNotFound], as a missing one does.
var ErrEmpty error = emptyError{}

// Object reads a data object with GET DATA, one of SP 800-73-5's or a card
// maker's, and returns its value: the contents of its 53 wrapper, or of the
// 7E or 7F61 that the Discovery Object and the BIT Group Template come in.
// [Card.Get] reads one of SP 800-73-5's into its type. A missing object
// fails with [ErrNotFound], an empty one with [ErrEmpty], and one the card
// guards with [ErrSecurityNotSatisfied].
func (c *Card) Object(ctx context.Context, object Tag) ([]byte, error) {
	data, err := tlv.Marshal(wire.GetData{Tag: tagBytes(object)})
	if err != nil {
		return nil, errorf("object %v: %w", object, err)
	}
	cmd := iso7816.Command{INS: wire.INSGetData, P1: wire.GetDataP1, P2: wire.GetDataP2, Data: data, Ne: iso7816.MaxNe}
	resp, err := c.ch.Send(ctx, cmd)
	if err != nil {
		return nil, errorf("object %v: %w", object, err)
	}
	if len(resp.Data) == 0 {
		return nil, errorf("object %v: %w", object, ErrEmpty)
	}
	want := wrapper(object)
	obj, _, err := tlv.Decode(resp.Data)
	switch {
	case err != nil:
		return nil, errorf("object %v: %w", object, err)
	case obj.Tag != want:
		return nil, errorf("object %v: answered with tag %v, not %v", object, obj.Tag, want)
	case len(obj.Value) == 0:
		return nil, errorf("object %v: %w", object, ErrEmpty)
	}
	return obj.Value, nil
}

// tagBytes is a tag's encoding, as GET DATA names it.
func tagBytes(t Tag) []byte {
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
