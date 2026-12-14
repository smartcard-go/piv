package biometric

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"time"
)

// Iris is an iris image record of ISO/IEC 19794-6:2011, as SP 800-76-2 table
// 9 profiles it for the PIV card's iris images.
type Iris struct {
	Certification byte // 0
	Eyes          byte // the eyes represented: 1 or 2
	Images        []IrisImage
}

// IrisImage is one iris representation.
type IrisImage struct {
	Captured                  time.Time
	Technology                byte
	Vendor, DeviceType        uint16
	Quality                   []IrisQuality
	Number                    uint16
	EyeLabel                  byte // 1 left, 2 right
	ImageType                 byte // 7: cropped and masked
	ImageFormat               byte // 10: monochrome JPEG 2000
	Properties                byte // orientation, scan type, compression history
	Width, Height             uint16
	BitDepth                  byte
	Range                     uint16
	Roll, RollUncertainty     uint16
	CenterXLow, CenterXHigh   uint16
	CenterYLow, CenterYHigh   uint16
	DiameterLow, DiameterHigh uint16
	Image                     []byte
}

// IrisQuality is a quality block: a score, and the algorithm that gave it.
type IrisQuality struct {
	Score           byte
	AlgorithmVendor uint16
	Algorithm       uint16
}

// ImageFormatJPEG2000 is ISO/IEC 19794-6's monochrome JPEG 2000, which SP
// 800-76-2 table 9 has iris images in.
const ImageFormatJPEG2000 = 0x0A

var (
	formatIris  = [4]byte{'I', 'I', 'R', 0}
	versionIris = [4]byte{'0', '2', '0', 0}
)

// irisHeader is the general header, 16 bytes.
type irisHeader struct {
	Format          [4]byte
	Version         [4]byte
	Length          uint32
	Representations uint16
	Certification   uint8
	Eyes            uint8
}

// captureTime is a capture date and time: 9 bytes, UTC.
type captureTime struct {
	Year                       uint16
	Month, Day, Hour, Min, Sec uint8
	Millisecond                uint16
}

// representationHeader is a representation's header up to its quality
// blocks.
type representationHeader struct {
	Length        uint32
	Captured      captureTime
	Technology    uint8
	Vendor        uint16
	DeviceType    uint16
	QualityBlocks uint8
}

type qualityBlock struct {
	Score           uint8
	AlgorithmVendor uint16
	Algorithm       uint16
}

// imageHeader is the rest of a representation's header, before its image.
type imageHeader struct {
	Number                    uint16
	EyeLabel                  uint8
	ImageType                 uint8
	ImageFormat               uint8
	Properties                uint8
	Width, Height             uint16
	BitDepth                  uint8
	Range                     uint16
	Roll, RollUncertainty     uint16
	CenterXLow, CenterXHigh   uint16
	CenterYLow, CenterYHigh   uint16
	DiameterLow, DiameterHigh uint16
	ImageLength               uint32
}

// Iris decodes the record's data block, an iris image record.
func (r *Record) Iris() (*Iris, error) {
	if r.Header.FormatOwner != OwnerSC37 || r.Header.FormatType != FormatIris {
		return nil, fmt.Errorf("%w: a data block of format %04X:%04X, not iris images", ErrMalformed, r.Header.FormatOwner, r.Header.FormatType)
	}
	return ParseIris(r.Data)
}

// ParseIris reads an ISO/IEC 19794-6:2011 iris image record.
func ParseIris(b []byte) (*Iris, error) {
	var h irisHeader
	n, err := binary.Decode(b, binary.BigEndian, &h)
	switch {
	case err != nil:
		return nil, fmt.Errorf("%w: an iris record of %d bytes", ErrMalformed, len(b))
	case h.Format != formatIris || h.Version != versionIris:
		return nil, fmt.Errorf("%w: a record of format %q, version %q, not ISO/IEC 19794-6:2011", ErrMalformed, h.Format[:], h.Version[:])
	case uint64(h.Length) != uint64(len(b)):
		return nil, fmt.Errorf("%w: a record of %d bytes that says %d", ErrMalformed, len(b), h.Length)
	}
	ir := &Iris{Certification: h.Certification, Eyes: h.Eyes}
	b = b[n:]
	for range h.Representations {
		var rh representationHeader
		if _, err := binary.Decode(b, binary.BigEndian, &rh); err != nil || uint64(rh.Length) > uint64(len(b)) {
			return nil, fmt.Errorf("%w: an iris representation is cut short", ErrMalformed)
		}
		if uint64(rh.Length) < uint64(binary.Size(rh)) {
			return nil, fmt.Errorf("%w: an iris representation of %d bytes, shorter than its own header", ErrMalformed, rh.Length)
		}
		img, err := parseIrisImage(b[:rh.Length], rh)
		if err != nil {
			return nil, err
		}
		ir.Images = append(ir.Images, img)
		b = b[rh.Length:]
	}
	if len(b) != 0 {
		return nil, fmt.Errorf("%w: %d bytes after the iris representations", ErrMalformed, len(b))
	}
	return ir, nil
}

func parseIrisImage(rep []byte, rh representationHeader) (IrisImage, error) {
	c := rh.Captured
	img := IrisImage{
		Captured:   time.Date(int(c.Year), time.Month(c.Month), int(c.Day), int(c.Hour), int(c.Min), int(c.Sec), int(c.Millisecond)*int(time.Millisecond), time.UTC),
		Technology: rh.Technology, Vendor: rh.Vendor, DeviceType: rh.DeviceType,
	}
	b := rep[binary.Size(rh):]
	for range rh.QualityBlocks {
		var q qualityBlock
		n, err := binary.Decode(b, binary.BigEndian, &q)
		if err != nil {
			return IrisImage{}, fmt.Errorf("%w: a quality block is cut short", ErrMalformed)
		}
		img.Quality = append(img.Quality, IrisQuality(q))
		b = b[n:]
	}
	var ih imageHeader
	n, err := binary.Decode(b, binary.BigEndian, &ih)
	if err != nil || uint64(ih.ImageLength) != uint64(len(b)-n) {
		return IrisImage{}, fmt.Errorf("%w: the iris image is cut short", ErrMalformed)
	}
	img.Number, img.EyeLabel, img.ImageType, img.ImageFormat, img.Properties = ih.Number, ih.EyeLabel, ih.ImageType, ih.ImageFormat, ih.Properties
	img.Width, img.Height, img.BitDepth, img.Range = ih.Width, ih.Height, ih.BitDepth, ih.Range
	img.Roll, img.RollUncertainty = ih.Roll, ih.RollUncertainty
	img.CenterXLow, img.CenterXHigh, img.CenterYLow, img.CenterYHigh = ih.CenterXLow, ih.CenterXHigh, ih.CenterYLow, ih.CenterYHigh
	img.DiameterLow, img.DiameterHigh = ih.DiameterLow, ih.DiameterHigh
	img.Image = bytes.Clone(b[n:])
	return img, nil
}

// MarshalBinary writes the record.
func (ir *Iris) MarshalBinary() ([]byte, error) {
	if len(ir.Images) > 0xFFFF {
		return nil, fmt.Errorf("%w: %d iris representations, at most 65535", ErrMalformed, len(ir.Images))
	}
	var body []byte
	for _, img := range ir.Images {
		if len(img.Quality) > 0xFF {
			return nil, fmt.Errorf("%w: %d quality blocks, at most 255", ErrMalformed, len(img.Quality))
		}
		if uint64(len(img.Image)) > 0xFFFFFFFF {
			return nil, fmt.Errorf("%w: iris image of %d bytes", ErrMalformed, len(img.Image))
		}
		c := img.Captured.UTC()
		rh := representationHeader{
			Captured: captureTime{
				Year: uint16(c.Year()), Month: uint8(c.Month()), Day: uint8(c.Day()), //nolint:gosec // a date
				Hour: uint8(c.Hour()), Min: uint8(c.Minute()), Sec: uint8(c.Second()), //nolint:gosec // a time
				Millisecond: uint16(c.Nanosecond() / int(time.Millisecond)), //nolint:gosec // below 1000
			},
			Technology: img.Technology, Vendor: img.Vendor, DeviceType: img.DeviceType,
			QualityBlocks: uint8(len(img.Quality)),
		}
		ih := imageHeader{
			Number: img.Number, EyeLabel: img.EyeLabel, ImageType: img.ImageType, ImageFormat: img.ImageFormat,
			Properties: img.Properties, Width: img.Width, Height: img.Height, BitDepth: img.BitDepth, Range: img.Range,
			Roll: img.Roll, RollUncertainty: img.RollUncertainty,
			CenterXLow: img.CenterXLow, CenterXHigh: img.CenterXHigh, CenterYLow: img.CenterYLow, CenterYHigh: img.CenterYHigh,
			DiameterLow: img.DiameterLow, DiameterHigh: img.DiameterHigh,
			ImageLength: uint32(len(img.Image)),
		}
		repLen := uint64(binary.Size(rh)) + uint64(len(img.Quality))*uint64(binary.Size(qualityBlock{})) + uint64(binary.Size(ih)) + uint64(len(img.Image))
		if repLen > 0xFFFFFFFF {
			return nil, fmt.Errorf("%w: iris representation of %d bytes", ErrMalformed, repLen)
		}
		rh.Length = uint32(repLen)
		var err error
		if body, err = binary.Append(body, binary.BigEndian, rh); err != nil {
			return nil, err
		}
		for _, q := range img.Quality {
			if body, err = binary.Append(body, binary.BigEndian, qualityBlock(q)); err != nil {
				return nil, err
			}
		}
		if body, err = binary.Append(body, binary.BigEndian, ih); err != nil {
			return nil, err
		}
		body = append(body, img.Image...)
	}
	h := irisHeader{Format: formatIris, Version: versionIris, Representations: uint16(len(ir.Images)), Certification: ir.Certification, Eyes: ir.Eyes}
	total := uint64(binary.Size(h)) + uint64(len(body))
	if total > 0xFFFFFFFF {
		return nil, fmt.Errorf("%w: iris record of %d bytes", ErrMalformed, total)
	}
	h.Length = uint32(total)
	b, err := binary.Append(nil, binary.BigEndian, h)
	return append(b, body...), err
}
