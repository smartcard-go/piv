package biometric

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// Minutiae is a finger minutiae record of INCITS 378-2004, as SP 800-76-2
// table 6 profiles it for the PIV card's fingerprint templates.
type Minutiae struct {
	ProductOwner, ProductType uint16 // the CBEFF product identifier, 6.4.4
	EquipmentCompliance       byte   // 4 bits, 6.4.5
	EquipmentID               uint16 // 12 bits, 6.4.6
	Width, Height             uint16 // the scanned image, in pixels
	ResolutionX, ResolutionY  uint16 // pixels per centimetre
	Views                     []FingerView
}

// FingerView is one finger's view, 6.5.
type FingerView struct {
	Position   byte // the finger, SP 800-76-2 table 8 column A
	View       byte // 4 bits
	Impression byte // 4 bits: 0 a live plain scan, 2 a non-live one
	Quality    byte // 0 to 100
	Minutiae   []Minutia
	Extended   []byte // the extended data, 6.6
}

// Minutia is one minutia, 6.5.2.
type Minutia struct {
	Type    MinutiaType
	X, Y    uint16 // 14 bits each, in pixels
	Angle   uint16 // in degrees, 0 to 358, as the record holds it in units of two
	Quality byte
}

// MinutiaType is a minutia's type, 6.5.2.1.
type MinutiaType byte

// The minutia types of SP 800-76-2 table 6 note 1.
const (
	MinutiaOther       MinutiaType = 0b00
	MinutiaRidgeEnding MinutiaType = 0b01
	MinutiaBifurcation MinutiaType = 0b10
)

// The record's identity, INCITS 378 6.4.1 and 6.4.2: "FMR\0" and " 20\0".
var (
	formatMinutiae  = [4]byte{'F', 'M', 'R', 0}
	versionMinutiae = [4]byte{' ', '2', '0', 0}
)

// minutiaeHeader is the general record header, INCITS 378 6.4: 26 bytes.
type minutiaeHeader struct {
	Format                    [4]byte
	Version                   [4]byte
	Length                    uint16
	ProductOwner, ProductType uint16
	Equipment                 uint16 // compliance, 4 bits, then ID, 12
	Width, Height             uint16
	ResolutionX, ResolutionY  uint16
	Views                     uint8
	Reserved                  uint8
}

// viewHeader is a finger view header, 6.5.1: 4 bytes.
type viewHeader struct {
	Position       uint8
	ViewImpression uint8 // view, 4 bits, then impression type, 4
	Quality        uint8
	Minutiae       uint8
}

// minutia is a minutia, 6.5.2: 6 bytes.
type minutia struct {
	TypeX   uint16 // type, 2 bits, then x, 14
	Y       uint16 // reserved, 2 bits, then y, 14
	Angle   uint8  // in units of two degrees
	Quality uint8
}

const (
	low14     = 0x3FFF
	low12     = 0x0FFF
	low4      = 0x0F
	angleUnit = 2 // degrees in a unit of a minutia's angle, 6.5.2.3
)

// Minutiae decodes the record's data block, a fingerprint template.
func (r *Record) Minutiae() (*Minutiae, error) {
	if r.Header.FormatOwner != OwnerINCITS || r.Header.FormatType != FormatMinutiae {
		return nil, fmt.Errorf("%w: a data block of format %04X:%04X, not minutiae", ErrMalformed, r.Header.FormatOwner, r.Header.FormatType)
	}
	return ParseMinutiae(r.Data)
}

// ParseMinutiae reads an INCITS 378-2004 finger minutiae record.
func ParseMinutiae(b []byte) (*Minutiae, error) {
	var h minutiaeHeader
	n, err := binary.Decode(b, binary.BigEndian, &h)
	switch {
	case err != nil:
		return nil, fmt.Errorf("%w: a minutiae record of %d bytes", ErrMalformed, len(b))
	case h.Format != formatMinutiae || h.Version != versionMinutiae:
		return nil, fmt.Errorf("%w: a record of format %q, version %q, not INCITS 378-2004", ErrMalformed, h.Format[:], h.Version[:])
	case uint64(h.Length) != uint64(len(b)):
		return nil, fmt.Errorf("%w: a record of %d bytes that says %d", ErrMalformed, len(b), h.Length)
	}
	m := &Minutiae{
		ProductOwner: h.ProductOwner, ProductType: h.ProductType,
		EquipmentCompliance: byte(h.Equipment >> 12), EquipmentID: h.Equipment & low12,
		Width: h.Width, Height: h.Height, ResolutionX: h.ResolutionX, ResolutionY: h.ResolutionY,
	}
	b = b[n:]
	for range h.Views {
		var vh viewHeader
		if n, err = binary.Decode(b, binary.BigEndian, &vh); err != nil {
			return nil, fmt.Errorf("%w: a finger view is cut short", ErrMalformed)
		}
		b = b[n:]
		v := FingerView{Position: vh.Position, View: vh.ViewImpression >> 4, Impression: vh.ViewImpression & low4, Quality: vh.Quality}
		for range vh.Minutiae {
			var mn minutia
			if n, err = binary.Decode(b, binary.BigEndian, &mn); err != nil {
				return nil, fmt.Errorf("%w: a minutia is cut short", ErrMalformed)
			}
			b = b[n:]
			v.Minutiae = append(v.Minutiae, Minutia{
				Type: MinutiaType(mn.TypeX >> 14), X: mn.TypeX & low14, Y: mn.Y & low14,
				Angle: uint16(mn.Angle) * angleUnit, Quality: mn.Quality,
			})
		}
		var extended uint16
		if n, err = binary.Decode(b, binary.BigEndian, &extended); err != nil || int(extended) > len(b)-n {
			return nil, fmt.Errorf("%w: the extended data is cut short", ErrMalformed)
		}
		if extended > 0 {
			v.Extended = bytes.Clone(b[n : n+int(extended)])
		}
		b = b[n+int(extended):]
		m.Views = append(m.Views, v)
	}
	if len(b) != 0 {
		return nil, fmt.Errorf("%w: %d bytes after the finger views", ErrMalformed, len(b))
	}
	return m, nil
}

// MarshalBinary writes the record.
func (m *Minutiae) MarshalBinary() ([]byte, error) {
	if len(m.Views) > 0xFF {
		return nil, fmt.Errorf("%w: %d finger views, at most 255", ErrMalformed, len(m.Views))
	}
	h := minutiaeHeader{
		Format: formatMinutiae, Version: versionMinutiae,
		ProductOwner: m.ProductOwner, ProductType: m.ProductType,
		Equipment: uint16(m.EquipmentCompliance&low4)<<12 | m.EquipmentID&low12,
		Width:     m.Width, Height: m.Height, ResolutionX: m.ResolutionX, ResolutionY: m.ResolutionY,
		Views: uint8(len(m.Views)),
	}
	var body []byte
	for _, v := range m.Views {
		if len(v.Minutiae) > 0xFF {
			return nil, fmt.Errorf("%w: %d minutiae in a view, at most 255", ErrMalformed, len(v.Minutiae))
		}
		if len(v.Extended) > 0xFFFF {
			return nil, fmt.Errorf("%w: %d bytes of extended data, at most 65535", ErrMalformed, len(v.Extended))
		}
		var err error
		if body, err = binary.Append(body, binary.BigEndian, viewHeader{
			Position: v.Position, ViewImpression: v.View<<4 | v.Impression&low4, Quality: v.Quality,
			Minutiae: uint8(len(v.Minutiae)),
		}); err != nil {
			return nil, err
		}
		for _, mn := range v.Minutiae {
			if mn.Angle/angleUnit > 0xFF {
				return nil, fmt.Errorf("%w: minutia angle %d out of range", ErrMalformed, mn.Angle)
			}
			if body, err = binary.Append(body, binary.BigEndian, minutia{
				TypeX: uint16(mn.Type)<<14 | mn.X&low14, Y: mn.Y & low14,
				Angle: uint8(mn.Angle / angleUnit), Quality: mn.Quality,
			}); err != nil {
				return nil, err
			}
		}
		body = binary.BigEndian.AppendUint16(body, uint16(len(v.Extended)))
		body = append(body, v.Extended...)
	}
	length := binary.Size(h) + len(body)
	if length > 0xFFFF {
		return nil, fmt.Errorf("%w: a minutiae record of %d bytes", ErrMalformed, length)
	}
	h.Length = uint16(length)
	b, err := binary.Append(nil, binary.BigEndian, h)
	return append(b, body...), err
}
