package main

import (
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"uuid"

	"github.com/smartcard-go/cms"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/biometric"
)

// recordJSON is a biometric record broken down: its CBEFF header, what its
// data block holds, and its signature block.
type recordJSON struct {
	Modality   string    `json:"modality"`
	Format     string    `json:"format"` // owner:type, such as 001B:0501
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

	Fingers   []fingerJSON         `json:"fingers,omitempty"`
	Images    []imageJSON          `json:"images,omitempty"`
	Signature *recordSignatureJSON `json:"signature,omitempty"`
}

type fingerJSON struct {
	Position   string `json:"position"` // INCITS 378's finger position, in words
	Impression string `json:"impression"`
	Quality    byte   `json:"quality"`
	Minutiae   int    `json:"minutiae"`
}

type imageJSON struct {
	Label  string `json:"label"`
	Format string `json:"format"`
	Width  uint16 `json:"width"`
	Height uint16 `json:"height"`
	Size   int    `json:"size"`
	About  string `json:"about,omitempty"` // the image's type, color space and source
}

type recordSignatureJSON struct {
	Algorithm   string    `json:"algorithm"`
	Signer      string    `json:"signer"`       // the pivSigner-DN
	Certificate string    `json:"certificate"`  // "the CHUID's", or the one it carries
	CardUUID    string    `json:"card_uuid"`    // the entryUUID it is bound to
	FASCN       string    `json:"fascn"`        // the pivFASC-N it is bound to
	SigningTime time.Time `json:"signing_time"` // where it says
}

// The record formats of SP 800-76-2 table 15, by owner and type.
var formatNames = map[[2]uint16]string{
	{biometric.OwnerINCITS, biometric.FormatMinutiae}:         "INCITS 378 finger minutiae",
	{biometric.OwnerINCITS, biometric.FormatFingerprintImage}: "INCITS 381 finger images",
	{biometric.OwnerINCITS, biometric.FormatFacial}:           "INCITS 385 facial images",
	{biometric.OwnerSC37, biometric.FormatIris}:               "ISO/IEC 19794-6 iris images",
}

// INCITS 378 6.5.1.1's finger positions, and 6.5.1.3's impression types.
var (
	fingerPositions = []string{
		"unknown finger", "right thumb", "right index finger", "right middle finger", "right ring finger", "right little finger",
		"left thumb", "left index finger", "left middle finger", "left ring finger", "left little finger",
	}
	impressions = []string{"live plain", "live rolled", "non-live plain", "non-live rolled"}
)

// INCITS 385 5.7's face image types, color spaces and source types.
var (
	faceTypes   = map[byte]string{0: "basic", 1: "full frontal", 2: "token frontal"}
	colorSpaces = map[byte]string{1: "sRGB", 2: "YUV 4:2:2", 3: "grayscale"}
	sourceTypes = map[byte]string{1: "a photograph, its source unknown", 2: "a digital still", 3: "a scanned photograph", 4: "a video frame, its source unknown", 5: "an analog video frame", 6: "a digital video frame"}
	digestNames = map[string]string{"2.16.840.1.101.3.4.2.1": "SHA-256", "2.16.840.1.101.3.4.2.2": "SHA-384", "2.16.840.1.101.3.4.2.3": "SHA-512"}
	schemeNames = map[string]string{"1.2.840.10045.4.3.2": "ECDSA", "1.2.840.10045.4.3.3": "ECDSA", "1.2.840.10045.4.3.4": "ECDSA", "1.2.840.10045.2.1": "ECDSA", "1.2.840.113549.1.1.1": "RSA", "1.2.840.113549.1.1.11": "RSA", "1.2.840.113549.1.1.12": "RSA", "1.2.840.113549.1.1.13": "RSA", "1.2.840.113549.1.1.10": "RSA-PSS"}
)

func nameOf(names []string, i byte) string {
	if int(i) < len(names) {
		return names[i]
	}
	return fmt.Sprintf("code %d", i)
}

// describeRecord breaks a biometric record down.
func describeRecord(modality string, raw []byte) (*recordJSON, error) {
	r, err := biometric.Parse(raw)
	if err != nil {
		return nil, err
	}
	h := r.Header
	out := &recordJSON{
		Modality:   modality,
		Format:     fmt.Sprintf("%04X:%04X", h.FormatOwner, h.FormatType),
		FormatName: formatNames[[2]uint16{h.FormatOwner, h.FormatType}],
		Signed:     h.SecurityOptions&0x01 != 0,
		Encrypted:  h.SecurityOptions&0x02 != 0,
		Created:    h.Created, ValidFrom: h.ValidFrom, ValidUntil: h.ValidUntil,
		Quality: h.Quality, Creator: h.Creator, FASCN: fascnText(h.FASCN[:]),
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
	out.Signature = describeSignature(r.SignatureBlock)
	return out, nil
}

// decodeData adds what the record's data block holds.
func decodeData(r *biometric.Record, out *recordJSON) error {
	switch r.Header.FormatType {
	case biometric.FormatMinutiae:
		m, err := r.Minutiae()
		if err != nil {
			return err
		}
		for _, v := range m.Views {
			out.Fingers = append(out.Fingers, fingerJSON{
				Position: nameOf(fingerPositions, v.Position), Impression: nameOf(impressions, v.Impression),
				Quality: v.Quality, Minutiae: len(v.Minutiae),
			})
		}
	case biometric.FormatFacial:
		f, err := r.Facial()
		if err != nil {
			return err
		}
		for i, img := range f.Images {
			format := map[byte]string{biometric.ImageJPEG: "JPEG", biometric.ImageJPEG2000: "JPEG 2000"}[img.DataType]
			var about []string
			for _, s := range []string{faceTypes[img.ImageType], colorSpaces[img.ColorSpace], sourceTypes[img.SourceType]} {
				if s != "" {
					about = append(about, s)
				}
			}
			out.Images = append(out.Images, imageJSON{
				Label: fmt.Sprintf("face %d", i+1), Format: format, Width: img.Width, Height: img.Height, Size: len(img.Image),
				About: strings.Join(about, ", "),
			})
		}
	case biometric.FormatIris:
		ir, err := r.Iris()
		if err != nil {
			return err
		}
		for _, img := range ir.Images {
			eye := map[byte]string{1: "left eye", 2: "right eye"}[img.EyeLabel]
			out.Images = append(out.Images, imageJSON{
				Label: eye, Format: "JPEG 2000", Width: img.Width, Height: img.Height, Size: len(img.Image),
				About: fmt.Sprintf("type %d, iris %d to %d pixels across", img.ImageType, img.DiameterLow, img.DiameterHigh),
			})
		}
	}
	return nil
}

// describeSignature reads a signature block's signer and what it binds the
// record to; it does not check it, as bio verify does.
func describeSignature(block []byte) *recordSignatureJSON {
	sd, err := cms.Parse(block)
	if err != nil || len(sd.Signers) == 0 {
		return nil
	}
	s := sd.Signers[0]
	out := &recordSignatureJSON{Certificate: "the CHUID's content signer's, left out"}
	out.Algorithm = fmt.Sprintf("%s with %s", schemeNames[s.SignatureAlgorithm.Algorithm.String()], digestNames[s.DigestAlgorithm.Algorithm.String()])
	if len(sd.Certificates) > 0 {
		out.Certificate = sd.Certificates[0].Subject.String()
	}
	if a, ok := s.Attribute(piv.OIDSignerDN); ok {
		var dn pkix.RDNSequence
		if a.Unmarshal(&dn) == nil {
			var n pkix.Name
			n.FillFromRDNSequence(&dn)
			out.Signer = n.String()
		}
	}
	if a, ok := s.Attribute(piv.OIDEntryUUID); ok {
		var b []byte
		if a.Unmarshal(&b) == nil && len(b) == 16 {
			out.CardUUID = uuid.UUID(b).String()
		}
	}
	if a, ok := s.Attribute(piv.OIDFASCN); ok {
		var b []byte
		if a.Unmarshal(&b) == nil {
			out.FASCN = fascnText(b)
		}
	}
	if a, ok := s.Attribute(cms.OIDSigningTime); ok {
		var t time.Time
		if a.Unmarshal(&t) == nil {
			out.SigningTime = t
		}
	}
	return out
}

func (r *recordJSON) write(w io.Writer) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	security := "not signed"
	if r.Signed {
		security = "signed"
	}
	if r.Encrypted {
		security += ", encrypted"
	}
	_, _ = fmt.Fprintf(tw, "record\t%s: %s (%s), %s\n", r.Modality, r.FormatName, r.Format, security)
	if !r.Created.IsZero() {
		_, _ = fmt.Fprintf(tw, "captured\t%s\n", r.Created.Format("2006-01-02 15:04:05 MST"))
	}
	if !r.ValidUntil.IsZero() {
		_, _ = fmt.Fprintf(tw, "valid\t%s to %s\n", r.ValidFrom.Format(time.DateOnly), r.ValidUntil.Format(time.DateOnly))
	}
	quality := strconv.Itoa(int(r.Quality))
	switch r.Quality {
	case -2:
		quality += " (not computed)"
	case -1:
		quality += " (could not be computed)"
	}
	_, _ = fmt.Fprintf(tw, "quality\t%s\n", quality)
	if r.Creator != "" {
		_, _ = fmt.Fprintf(tw, "creator\t%s\n", r.Creator)
	}
	_, _ = fmt.Fprintf(tw, "FASC-N\t%s\n", r.FASCN)
	for _, f := range r.Fingers {
		_, _ = fmt.Fprintf(tw, "finger\t%s, %s, quality %d, %d minutiae\n", f.Position, f.Impression, f.Quality, f.Minutiae)
	}
	for _, i := range r.Images {
		line := fmt.Sprintf("%s: %s, %d×%d, %d bytes", i.Label, i.Format, i.Width, i.Height, i.Size)
		if i.About != "" {
			line += ", " + i.About
		}
		_, _ = fmt.Fprintf(tw, "image\t%s\n", line)
	}
	if s := r.Signature; s != nil {
		_, _ = fmt.Fprintf(tw, "signature\t%s, by %s\n", s.Algorithm, s.Signer)
		_, _ = fmt.Fprintf(tw, "  certificate\t%s\n", s.Certificate)
		_, _ = fmt.Fprintf(tw, "  bound to\tcard %s, FASC-N %s\n", s.CardUUID, s.FASCN)
		if !s.SigningTime.IsZero() {
			_, _ = fmt.Fprintf(tw, "  signed\t%s\n", s.SigningTime.Format(time.DateOnly))
		}
		_, _ = fmt.Fprintf(tw, "  \tpiv bio verify --roots checks it\n")
	}
	return tw.Flush()
}

// fascnText is a FASC-N's fields, dash-separated, or its bytes in hex where
// it is not one.
func fascnText(b []byte) string {
	if f, err := piv.ParseFASCN(b); err == nil {
		return f.String()
	}
	return strings.ToUpper(hex.EncodeToString(b))
}
