package render

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/smartcard-go/cms"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/biometric"
)

// RecordJSON describes a biometric CBEFF record for both text and --json output.
type RecordJSON struct {
	Modality   string    `json:"modality"`
	Format     string    `json:"format"`
	FormatName string    `json:"format_name"`
	Signed     bool      `json:"signed"`
	Encrypted  bool      `json:"encrypted"`
	Created    time.Time `json:"created"`
	ValidFrom  time.Time `json:"valid_from"`
	ValidUntil time.Time `json:"valid_until"`
	Quality    int8      `json:"quality"`
	Creator    string    `json:"creator"`
	FASCN      string    `json:"fascn"`
	DataLength int       `json:"data_length"`

	Fingers   []FingerJSON         `json:"fingers,omitempty"`
	Images    []ImageJSON          `json:"images,omitempty"`
	Signature *RecordSignatureJSON `json:"signature,omitempty"`
}

// FingerJSON describes one INCITS 378 finger view.
type FingerJSON struct {
	Position   string `json:"position"`
	Impression string `json:"impression"`
	Quality    byte   `json:"quality"`
	Minutiae   int    `json:"minutiae"`
}

// ImageJSON describes one facial or iris image in a biometric record.
type ImageJSON struct {
	Label  string `json:"label"`
	Format string `json:"format"`
	Width  uint16 `json:"width"`
	Height uint16 `json:"height"`
	Size   int    `json:"size"`
	About  string `json:"about,omitempty"`
}

// RecordSignatureJSON summarizes the CMS signature block of a biometric record.
type RecordSignatureJSON struct {
	Algorithm   string    `json:"algorithm"`
	Signer      string    `json:"signer"`
	Certificate string    `json:"certificate"`
	CardUUID    string    `json:"card_uuid"`
	FASCN       string    `json:"fascn"`
	SigningTime time.Time `json:"signing_time"`
}

var (
	formatNames = map[[2]uint16]string{
		{biometric.OwnerINCITS, biometric.FormatMinutiae}:         "INCITS 378 finger minutiae",
		{biometric.OwnerINCITS, biometric.FormatFingerprintImage}: "INCITS 381 finger images",
		{biometric.OwnerINCITS, biometric.FormatFacial}:           "INCITS 385 facial images",
		{biometric.OwnerSC37, biometric.FormatIris}:               "ISO/IEC 19794-6 iris images",
	}
	fingerPositions = []string{
		"unknown finger", "right thumb", "right index finger", "right middle finger", "right ring finger", "right little finger",
		"left thumb", "left index finger", "left middle finger", "left ring finger", "left little finger",
	}
	impressions = []string{"live plain", "live rolled", "non-live plain", "non-live rolled"}
	faceTypes   = map[byte]string{0: "basic", 1: "full frontal", 2: "token frontal"}
	colorSpaces = map[byte]string{1: "sRGB", 2: "YUV 4:2:2", 3: "grayscale"}
	sourceTypes = map[byte]string{
		1: "a photograph, its source unknown",
		2: "a digital still",
		3: "a scanned photograph",
		4: "a video frame, its source unknown",
		5: "an analog video frame",
		6: "a digital video frame",
	}
	digestNames = map[string]string{
		"2.16.840.1.101.3.4.2.1": "SHA-256",
		"2.16.840.1.101.3.4.2.2": "SHA-384",
		"2.16.840.1.101.3.4.2.3": "SHA-512",
	}
	schemeNames = map[string]string{
		"1.2.840.10045.4.3.2":   "ECDSA",
		"1.2.840.10045.4.3.3":   "ECDSA",
		"1.2.840.10045.4.3.4":   "ECDSA",
		"1.2.840.10045.2.1":     "ECDSA",
		"1.2.840.113549.1.1.1":  "RSA",
		"1.2.840.113549.1.1.11": "RSA",
		"1.2.840.113549.1.1.12": "RSA",
		"1.2.840.113549.1.1.13": "RSA",
		"1.2.840.113549.1.1.10": "RSA-PSS",
	}
)

func nameOf(names []string, i byte) string {
	if int(i) < len(names) {
		return names[i]
	}
	return fmt.Sprintf("code %d", i)
}

// DescribeRecord parses and summarizes a raw biometric CBEFF record.
func DescribeRecord(modality string, raw []byte) (*RecordJSON, error) {
	r, err := biometric.Parse(raw)
	if err != nil {
		return nil, err
	}
	h := r.Header
	out := &RecordJSON{
		Modality:   modality,
		Format:     fmt.Sprintf("%04X:%04X", h.FormatOwner, h.FormatType),
		FormatName: formatNames[[2]uint16{h.FormatOwner, h.FormatType}],
		Signed:     h.Signed(),
		Encrypted:  h.Encrypted(),
		Created:    h.Created,
		ValidFrom:  h.ValidFrom,
		ValidUntil: h.ValidUntil,
		Quality:    h.Quality,
		Creator:    h.Creator,
		FASCN:      fascnText(h.FASCN[:]),
		DataLength: len(r.Data),
	}
	if out.FormatName == "" {
		out.FormatName = "a format SP 800-76-2 does not list"
	}
	if !out.Encrypted {
		if err := decodeData(r, out); err != nil {
			return nil, err
		}
	}
	out.Signature = describeRecordSignature(r.SignatureBlock)
	return out, nil
}

func decodeData(r *biometric.Record, out *RecordJSON) error {
	switch r.Header.FormatType {
	case biometric.FormatMinutiae:
		m, err := r.Minutiae()
		if err != nil {
			return err
		}
		for _, v := range m.Views {
			out.Fingers = append(out.Fingers, FingerJSON{
				Position:   nameOf(fingerPositions, v.Position),
				Impression: nameOf(impressions, v.Impression),
				Quality:    v.Quality,
				Minutiae:   len(v.Minutiae),
			})
		}
	case biometric.FormatFacial:
		f, err := r.Facial()
		if err != nil {
			return err
		}
		for i, img := range f.Images {
			var format string
			switch img.DataType {
			case biometric.ImageJPEG:
				format = "JPEG"
			case biometric.ImageJPEG2000:
				format = "JPEG 2000"
			}
			var about []string
			for _, s := range []string{faceTypes[img.ImageType], colorSpaces[img.ColorSpace], sourceTypes[img.SourceType]} {
				if s != "" {
					about = append(about, s)
				}
			}
			out.Images = append(out.Images, ImageJSON{
				Label:  fmt.Sprintf("face %d", i+1),
				Format: format,
				Width:  img.Width,
				Height: img.Height,
				Size:   len(img.Image),
				About:  strings.Join(about, ", "),
			})
		}
	case biometric.FormatIris:
		ir, err := r.Iris()
		if err != nil {
			return err
		}
		for _, img := range ir.Images {
			var eye string
			switch img.EyeLabel {
			case 1:
				eye = "left eye"
			case 2:
				eye = "right eye"
			}
			out.Images = append(out.Images, ImageJSON{
				Label:  eye,
				Format: "JPEG 2000",
				Width:  img.Width,
				Height: img.Height,
				Size:   len(img.Image),
				About:  fmt.Sprintf("type %d, iris %d to %d pixels across", img.ImageType, img.DiameterLow, img.DiameterHigh),
			})
		}
	}
	return nil
}

func describeRecordSignature(block []byte) *RecordSignatureJSON {
	sd, err := cms.Parse(block)
	if err != nil || len(sd.Signers) == 0 {
		return nil
	}
	s := sd.Signers[0]
	out := &RecordSignatureJSON{
		Algorithm:   fmt.Sprintf("%s with %s", schemeNames[s.SignatureAlgorithm.Algorithm.String()], digestNames[s.DigestAlgorithm.Algorithm.String()]),
		Certificate: "the CHUID's content signer's, left out",
	}
	if len(sd.Certificates) > 0 {
		out.Certificate = sd.Certificates[0].Subject.String()
	}
	if a, ok := s.Attribute(piv.OIDSignerDN); ok {
		out.Signer, _ = SignerName(a)
	}
	if a, ok := s.Attribute(piv.OIDEntryUUID); ok {
		if id, ok := EntryUUID(a); ok {
			out.CardUUID = id.String()
		}
	}
	if a, ok := s.Attribute(piv.OIDFASCN); ok {
		if b, ok := Octets(a); ok {
			out.FASCN = fascnText(b)
		}
	}
	if a, ok := s.Attribute(cms.OIDSigningTime); ok {
		out.SigningTime, _ = SigningTime(a)
	}
	return out
}

// Write renders r as an aligned table.
func (r *RecordJSON) Write(w io.Writer) error {
	s := NewSheet(w)
	s.Header("field", "value")
	security := "not signed"
	if r.Signed {
		security = "signed"
	}
	if r.Encrypted {
		security += ", encrypted"
	}
	s.Row("record", fmt.Sprintf("%s: %s (%s), %s", r.Modality, r.FormatName, r.Format, security))
	if !r.Created.IsZero() {
		s.Row("captured", r.Created.Format("2006-01-02 15:04:05 MST"))
	}
	if !r.ValidUntil.IsZero() {
		s.Row("valid", fmt.Sprintf("%s to %s", r.ValidFrom.Format(time.DateOnly), r.ValidUntil.Format(time.DateOnly)))
	}
	quality := strconv.Itoa(int(r.Quality))
	switch r.Quality {
	case -2:
		quality += " (not computed)"
	case -1:
		quality += " (could not be computed)"
	}
	s.Row("quality", quality)
	if r.Creator != "" {
		s.Row("creator", r.Creator)
	}
	s.Row("FASC-N", r.FASCN)
	for _, f := range r.Fingers {
		s.Row("finger", fmt.Sprintf("%s, %s, quality %d, %d minutiae", f.Position, f.Impression, f.Quality, f.Minutiae))
	}
	for _, i := range r.Images {
		line := fmt.Sprintf("%s: %s, %d×%d, %d bytes", i.Label, i.Format, i.Width, i.Height, i.Size)
		if i.About != "" {
			line += ", " + i.About
		}
		s.Row("image", line)
	}
	if sig := r.Signature; sig != nil {
		s.Row("signature", fmt.Sprintf("%s, by %s", sig.Algorithm, sig.Signer))
		s.Row("  certificate", sig.Certificate)
		s.Row("  bound to", fmt.Sprintf("card %s, FASC-N %s", sig.CardUUID, sig.FASCN))
		if !sig.SigningTime.IsZero() {
			s.Row("  signed", sig.SigningTime.Format(time.DateOnly))
		}
		s.Row("  ", "piv check signatures --roots checks it")
	}
	return s.Flush()
}

func fascnText(b []byte) string {
	if f, err := piv.ParseFASCN(b); err == nil {
		return f.String()
	}
	return HexOf(b)
}
