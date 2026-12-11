package biometric

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// Facial is a facial image record of INCITS 385-2004, as SP 800-76-2 table
// 12 profiles it for the PIV card's facial image.
type Facial struct {
	Images []FacialImage
}

// FacialImage is one facial image, with what is known of the face, 5.5 to
// 5.8.
type FacialImage struct {
	Gender, EyeColor, HairColor byte
	FeatureMask                 [3]byte
	Expression                  uint16
	Pose, PoseUncertainty       [3]byte // yaw, pitch, roll
	FeaturePoints               []FeaturePoint

	ImageType  byte // 1: full frontal
	DataType   byte // 0: JPEG, 1: JPEG 2000
	Width      uint16
	Height     uint16
	ColorSpace byte // 1: sRGB
	SourceType byte // 2: digital still, 6: digital video
	DeviceType uint16
	Quality    uint16
	Image      []byte // the image, as DataType encodes it
}

// FeaturePoint is a facial feature point, 5.6.
type FeaturePoint struct {
	Type, Point byte
	X, Y        uint16
}

// The image data types of INCITS 385 5.7.2.
const (
	ImageJPEG     = 0
	ImageJPEG2000 = 1
)

var (
	formatFacial  = [4]byte{'F', 'A', 'C', 0}
	versionFacial = [4]byte{'0', '1', '0', 0}
)

// facialHeader is the facial header, INCITS 385 5.4: 14 bytes.
type facialHeader struct {
	Format  [4]byte
	Version [4]byte
	Length  uint32
	Images  uint16
}

// facialInformation is the facial information, 5.5: 20 bytes.
type facialInformation struct {
	BlockLength           uint32
	FeaturePoints         uint16
	Gender                uint8
	EyeColor              uint8
	HairColor             uint8
	FeatureMask           [3]byte
	Expression            uint16
	Pose, PoseUncertainty [3]byte
}

// featurePoint is a feature point, 5.6.3: 8 bytes.
type featurePoint struct {
	Type     uint8
	Point    uint8
	X, Y     uint16
	Reserved uint16
}

// imageInformation is the image information, 5.7: 12 bytes.
type imageInformation struct {
	ImageType  uint8
	DataType   uint8
	Width      uint16
	Height     uint16
	ColorSpace uint8
	SourceType uint8
	DeviceType uint16
	Quality    uint16
}

// Facial decodes the record's data block, a facial image record.
func (r *Record) Facial() (*Facial, error) {
	if r.Header.FormatOwner != OwnerINCITS || r.Header.FormatType != FormatFacial {
		return nil, fmt.Errorf("%w: a data block of format %04X:%04X, not a facial image", ErrMalformed, r.Header.FormatOwner, r.Header.FormatType)
	}
	return ParseFacial(r.Data)
}

// ParseFacial reads an INCITS 385-2004 facial image record.
func ParseFacial(b []byte) (*Facial, error) {
	var h facialHeader
	n, err := binary.Decode(b, binary.BigEndian, &h)
	switch {
	case err != nil:
		return nil, fmt.Errorf("%w: a facial record of %d bytes", ErrMalformed, len(b))
	case h.Format != formatFacial || h.Version != versionFacial:
		return nil, fmt.Errorf("%w: a record of format %q, version %q, not INCITS 385-2004", ErrMalformed, h.Format[:], h.Version[:])
	case uint64(h.Length) != uint64(len(b)):
		return nil, fmt.Errorf("%w: a record of %d bytes that says %d", ErrMalformed, len(b), h.Length)
	}
	f := &Facial{}
	b = b[n:]
	for range h.Images {
		var info facialInformation
		if _, err := binary.Decode(b, binary.BigEndian, &info); err != nil || uint64(info.BlockLength) > uint64(len(b)) {
			return nil, fmt.Errorf("%w: a facial image is cut short", ErrMalformed)
		}
		if uint64(info.BlockLength) < uint64(binary.Size(info)) {
			return nil, fmt.Errorf("%w: a facial image block of %d bytes, shorter than its own information", ErrMalformed, info.BlockLength)
		}
		block, rest := b[:info.BlockLength], b[info.BlockLength:]
		img, err := parseFacialImage(block, info)
		if err != nil {
			return nil, err
		}
		f.Images = append(f.Images, img)
		b = rest
	}
	if len(b) != 0 {
		return nil, fmt.Errorf("%w: %d bytes after the facial images", ErrMalformed, len(b))
	}
	return f, nil
}

func parseFacialImage(block []byte, info facialInformation) (FacialImage, error) {
	img := FacialImage{
		Gender: info.Gender, EyeColor: info.EyeColor, HairColor: info.HairColor,
		FeatureMask: info.FeatureMask, Expression: info.Expression,
		Pose: info.Pose, PoseUncertainty: info.PoseUncertainty,
	}
	b := block[binary.Size(info):]
	for range info.FeaturePoints {
		var fp featurePoint
		n, err := binary.Decode(b, binary.BigEndian, &fp)
		if err != nil {
			return FacialImage{}, fmt.Errorf("%w: a feature point is cut short", ErrMalformed)
		}
		img.FeaturePoints = append(img.FeaturePoints, FeaturePoint{Type: fp.Type, Point: fp.Point, X: fp.X, Y: fp.Y})
		b = b[n:]
	}
	var ii imageInformation
	n, err := binary.Decode(b, binary.BigEndian, &ii)
	if err != nil {
		return FacialImage{}, fmt.Errorf("%w: the image information is cut short", ErrMalformed)
	}
	img.ImageType, img.DataType = ii.ImageType, ii.DataType
	img.Width, img.Height = ii.Width, ii.Height
	img.ColorSpace, img.SourceType = ii.ColorSpace, ii.SourceType
	img.DeviceType, img.Quality = ii.DeviceType, ii.Quality
	img.Image = bytes.Clone(b[n:])
	return img, nil
}

// MarshalBinary writes the record.
func (f *Facial) MarshalBinary() ([]byte, error) {
	if len(f.Images) > 0xFFFF {
		return nil, fmt.Errorf("%w: %d facial images, at most 65535", ErrMalformed, len(f.Images))
	}
	var body []byte
	for _, img := range f.Images {
		if len(img.FeaturePoints) > 0xFFFF {
			return nil, fmt.Errorf("%w: %d feature points, at most 65535", ErrMalformed, len(img.FeaturePoints))
		}
		info := facialInformation{
			FeaturePoints: uint16(len(img.FeaturePoints)),
			Gender:        img.Gender, EyeColor: img.EyeColor, HairColor: img.HairColor,
			FeatureMask: img.FeatureMask, Expression: img.Expression,
			Pose: img.Pose, PoseUncertainty: img.PoseUncertainty,
		}
		length := uint64(binary.Size(info)) + uint64(len(img.FeaturePoints))*uint64(binary.Size(featurePoint{})) + uint64(binary.Size(imageInformation{})) + uint64(len(img.Image))
		if length > 0xFFFFFFFF {
			return nil, fmt.Errorf("%w: facial image block of %d bytes", ErrMalformed, length)
		}
		info.BlockLength = uint32(length)
		var err error
		if body, err = binary.Append(body, binary.BigEndian, info); err != nil {
			return nil, err
		}
		for _, fp := range img.FeaturePoints {
			if body, err = binary.Append(body, binary.BigEndian, featurePoint{Type: fp.Type, Point: fp.Point, X: fp.X, Y: fp.Y}); err != nil {
				return nil, err
			}
		}
		if body, err = binary.Append(body, binary.BigEndian, imageInformation{
			ImageType: img.ImageType, DataType: img.DataType, Width: img.Width, Height: img.Height,
			ColorSpace: img.ColorSpace, SourceType: img.SourceType, DeviceType: img.DeviceType, Quality: img.Quality,
		}); err != nil {
			return nil, err
		}
		body = append(body, img.Image...)
	}
	h := facialHeader{Format: formatFacial, Version: versionFacial, Images: uint16(len(f.Images))}
	total := uint64(binary.Size(h)) + uint64(len(body))
	if total > 0xFFFFFFFF {
		return nil, fmt.Errorf("%w: facial record of %d bytes", ErrMalformed, total)
	}
	h.Length = uint32(total)
	b, err := binary.Append(nil, binary.BigEndian, h)
	return append(b, body...), err
}
