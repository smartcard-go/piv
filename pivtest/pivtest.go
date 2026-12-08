// Package pivtest is a PIV card in memory, for testing code that reads a PIV
// application without a card.
//
//	card := pivtest.NewCard()
//	card.SetCertificate(piv.SlotAuthentication, cert)
//
//	c, err := piv.Select(ctx, card) // as an iso7816.Transmitter
//
// or behind package pcsc's own fake, for code that finds the card through
// pcsc:
//
//	svc := pcsctest.Use(t)
//	svc.AddReader("Reader 0", &pcsctest.Card{Respond: card.Respond})
//
// It answers SELECT, GET DATA and GET RESPONSE as SP 800-73-4 part 2 lays
// them out, over ISO/IEC 7816-4: an answer of more than 256 bytes comes in
// 256-byte pieces with 61XX, and a chained command is put together before it
// is answered.
package pivtest

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"fmt"
	"sync"
	"uuid"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv"
)

// aid is the PIV application's full AID, version 1.0.
var aid = []byte{0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00}

// maxPiece is the most an answer gives before 61XX says there is more.
const maxPiece = 256

var _ iso7816.Transmitter = (*Card)(nil)

// Card is a PIV card. It is safe for concurrent use.
type Card struct {
	mu       sync.Mutex
	objects  map[tlv.Tag][]byte // each object as GET DATA answers it, wrapper included
	template []byte             // the application property template SELECT answers with
	selected bool
	pending  []byte // the rest of an answer, for GET RESPONSE
	chained  []byte // the data of a command chain so far
}

// NewCard is a card with a PIV application of version 1.0 that lists no
// algorithms, whose Discovery Object names the application PIN alone, and that
// holds no CHUID and no certificates.
func NewCard() *Card {
	c := &Card{objects: make(map[tlv.Tag][]byte)}
	c.SetAlgorithms()
	c.SetObject(piv.ObjectDiscovery, tlv.Append(tlv.Append(nil, 0x4F, aid), 0x5F2F, []byte{0x40, 0x00}))
	return c
}

// SetAlgorithms sets the algorithms the application lists in its cryptographic
// algorithms template, AC, when selected. With none, the template is left out,
// as SP 800-73-4 allows.
func (c *Card) SetAlgorithms(algs ...piv.Algorithm) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.template = tlv.AppendConstructed(nil, 0x61, func(b []byte) []byte {
		b = tlv.Append(b, 0x4F, aid[5:])
		b = tlv.AppendConstructed(b, 0x79, func(b []byte) []byte { return tlv.Append(b, 0x4F, aid[:5]) })
		if len(algs) == 0 {
			return b
		}
		return tlv.AppendConstructed(b, 0xAC, func(b []byte) []byte {
			for _, a := range algs {
				b = tlv.Append(b, 0x80, []byte{byte(a)})
			}
			return tlv.Append(b, 0x06, []byte{0x00})
		})
	})
}

// SetObject sets a data object's value, which GET DATA answers wrapped in 53,
// or in its own tag for the Discovery Object, 7E, and the BIT Group Template,
// 7F61. A nil value removes the object.
func (c *Card) SetObject(object tlv.Tag, value []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if value == nil {
		delete(c.objects, object)
		return
	}
	wrapper := tlv.Tag(0x53)
	if object == piv.ObjectDiscovery || object == piv.ObjectBiometricGroup {
		wrapper = object
	}
	c.objects[object] = tlv.Append(nil, wrapper, value)
}

// SetCertificate puts cert in slot s, as a certificate object of SP 800-73-4.
func (c *Card) SetCertificate(s piv.Slot, cert *x509.Certificate) {
	c.setCertificate(s, cert.Raw, 0x00)
}

// SetCompressedCertificate puts cert in slot s compressed with gzip, with the
// CertInfo bit that says so set, as SP 800-73-4 allows for a certificate too
// large for the card.
func (c *Card) SetCompressedCertificate(s piv.Slot, cert *x509.Certificate) {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	_, _ = zw.Write(cert.Raw) // a bytes.Buffer does not fail
	_ = zw.Close()
	c.setCertificate(s, b.Bytes(), 0x01)
}

func (c *Card) setCertificate(s piv.Slot, der []byte, info byte) {
	object, ok := s.CertificateObject()
	if !ok {
		panic(fmt.Sprintf("pivtest: slot %v holds no certificate", s))
	}
	value := tlv.Append(nil, 0x70, der)
	value = tlv.Append(value, 0x71, []byte{info})
	value = tlv.Append(value, 0xFE, nil)
	c.SetObject(object, value)
}

// SetCHUID gives the card a CHUID with ch's data elements, laid out as SP
// 800-73-4 has them: the FASC-N, 30; the GUID, 34; the expiration date, 35;
// the Cardholder UUID, 36, where ch has one; then an empty issuer signature,
// 3E, since this card cannot sign, and the error detection code, FE. A ch
// without a FASC-N gets 25 bytes of zeros, since the element is mandatory.
// Signed is not used.
func (c *Card) SetCHUID(ch piv.CHUID) {
	fascn := ch.FASCN
	if len(fascn) == 0 {
		fascn = make([]byte, 25)
	}
	value := tlv.Append(nil, 0x30, fascn)
	value = tlv.Append(value, 0x34, ch.CardUUID[:])
	value = tlv.Append(value, 0x35, []byte(ch.Expiry.Format("20060102")))
	if ch.CardholderUUID != (uuid.UUID{}) {
		value = tlv.Append(value, 0x36, ch.CardholderUUID[:])
	}
	value = tlv.Append(value, 0x3E, nil)
	value = tlv.Append(value, 0xFE, nil)
	c.SetObject(piv.ObjectCHUID, value)
}

// Transmit answers command, as a card would.
func (c *Card) Transmit(ctx context.Context, command []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return c.Respond(command)
}

// Respond answers command, as a card would. Its signature is that of
// pcsctest.Card's Respond.
func (c *Card) Respond(command []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cmd, err := iso7816.ParseCommand(command)
	if err != nil {
		return status(iso7816.ErrWrongLength), nil
	}
	if cmd.INS != 0xC0 {
		c.pending = nil
	}
	if cmd.CLA&0x10 != 0 { // more of the command follows
		c.chained = append(c.chained, cmd.Data...)
		return status(iso7816.StatusOK), nil
	}
	if len(c.chained) > 0 {
		cmd.Data, c.chained = append(c.chained, cmd.Data...), nil
	}
	switch cmd.INS {
	case 0xA4:
		return c.selectApplication(cmd), nil
	case 0xC0:
		return c.getResponse(), nil
	case 0xCB:
		return c.getData(cmd), nil
	}
	return status(iso7816.ErrINSNotSupported), nil
}

func (c *Card) selectApplication(cmd iso7816.Command) []byte {
	c.selected = cmd.P1 == 0x04 && len(cmd.Data) >= 5 && bytes.HasPrefix(aid, cmd.Data)
	if !c.selected {
		return status(iso7816.ErrFileNotFound)
	}
	return c.answer(c.template)
}

func (c *Card) getData(cmd iso7816.Command) []byte {
	switch {
	case !c.selected:
		return status(iso7816.ErrINSNotSupported)
	case cmd.P1 != 0x3F || cmd.P2 != 0xFF:
		return status(iso7816.ErrIncorrectP1P2)
	}
	name, ok := tlv.Find(cmd.Data, 0x5C)
	if !ok || len(name) == 0 || len(name) > 3 {
		return status(iso7816.ErrIncorrectData)
	}
	var object tlv.Tag
	for _, b := range name {
		object = object<<8 | tlv.Tag(b)
	}
	answer, ok := c.objects[object]
	if !ok {
		return status(iso7816.ErrFileNotFound)
	}
	return c.answer(answer)
}

func (c *Card) getResponse() []byte {
	if len(c.pending) == 0 {
		return status(iso7816.ErrConditionsNotSatisfied)
	}
	data := c.pending
	c.pending = nil
	return c.answer(data)
}

// answer is data, or its first 256 bytes and a 61XX saying how much follows.
func (c *Card) answer(data []byte) []byte {
	if len(data) <= maxPiece {
		return append(bytes.Clone(data), 0x90, 0x00)
	}
	c.pending = data[maxPiece:]
	more := byte(min(len(c.pending), maxPiece)) // 256 or more is 00
	return append(bytes.Clone(data[:maxPiece]), 0x61, more)
}

func status(s iso7816.Status) []byte { return []byte{s.SW1(), s.SW2()} }
