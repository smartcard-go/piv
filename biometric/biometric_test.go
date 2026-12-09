package biometric_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/smartcard-go/piv/biometric"
)

func minutiae() *biometric.Minutiae {
	return &biometric.Minutiae{
		ProductOwner: 0x0101, ProductType: 0x0001, EquipmentCompliance: 0b1000, EquipmentID: 0x123,
		Width: 400, Height: 500, ResolutionX: 197, ResolutionY: 197,
		Views: []biometric.FingerView{
			{Position: 2, Quality: 80, Minutiae: []biometric.Minutia{
				{Type: biometric.MinutiaRidgeEnding, X: 100, Y: 200, Angle: 90, Quality: 60},
				{Type: biometric.MinutiaBifurcation, X: 0x3FFF, Y: 7, Angle: 358, Quality: 1},
			}},
			{Position: 7, Impression: 2, Quality: 100, Minutiae: []biometric.Minutia{{Type: biometric.MinutiaOther, X: 1, Y: 1}}, Extended: []byte{}},
		},
	}
}

// INCITS 378-2004 as SP 800-76-2 table 6 has it: "FMR\0", " 20\0", a 2-byte
// length, and 26 bytes before the first finger view.
func TestMinutiae(t *testing.T) {
	in := minutiae()
	b, err := in.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(b, []byte("FMR\x00 20\x00")) || int(binary.BigEndian.Uint16(b[8:])) != len(b) {
		t.Errorf("header % X", b[:10])
	}
	if want := 26 + (4 + 2*6 + 2) + (4 + 6 + 2); len(b) != want {
		t.Errorf("%d bytes, want %d", len(b), want)
	}
	out, err := biometric.ParseMinutiae(b)
	if err != nil {
		t.Fatal(err)
	}
	in.Views[1].Extended = nil // no extended data reads as none
	if diff := cmp.Diff(in, out); diff != "" {
		t.Errorf("round trip mismatch (-want +got):\n%s", diff)
	}
}

func TestFacial(t *testing.T) {
	in := &biometric.Facial{Images: []biometric.FacialImage{{
		Gender: 1, Expression: 1, FeaturePoints: []biometric.FeaturePoint{{Type: 1, Point: 0x31, X: 10, Y: 20}},
		ImageType: 1, DataType: biometric.ImageJPEG2000, Width: 420, Height: 560, ColorSpace: 1, SourceType: 2, Quality: 0,
		Image: []byte("a JPEG 2000 image"),
	}}}
	b, err := in.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	// INCITS 385: a 14-byte header, 20 of facial information, 8 a feature
	// point, 12 of image information, then the image.
	if !bytes.HasPrefix(b, []byte("FAC\x00010\x00")) || len(b) != 14+20+8+12+len("a JPEG 2000 image") {
		t.Errorf("% X", b)
	}
	out, err := biometric.ParseFacial(b)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(in, out); diff != "" {
		t.Errorf("round trip mismatch (-want +got):\n%s", diff)
	}
}

func TestIris(t *testing.T) {
	in := &biometric.Iris{Eyes: 1, Images: []biometric.IrisImage{{
		Captured: time.Date(2026, 12, 8, 10, 11, 12, 345*int(time.Millisecond), time.UTC),
		Vendor:   0x0042, Quality: []biometric.IrisQuality{{Score: 90, AlgorithmVendor: 1, Algorithm: 2}},
		Number: 1, EyeLabel: 1, ImageType: 7, ImageFormat: biometric.ImageFormatJPEG2000, Properties: 0b01010101,
		Width: 320, Height: 240, BitDepth: 8, CenterXLow: 160, CenterXHigh: 161, CenterYLow: 120, CenterYHigh: 121,
		DiameterLow: 200, DiameterHigh: 210, Image: []byte("iris"),
	}}}
	b, err := in.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(b, []byte("IIR\x00020\x00")) || int(binary.BigEndian.Uint32(b[8:])) != len(b) {
		t.Errorf("header % X", b[:12])
	}
	out, err := biometric.ParseIris(b)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(in, out); diff != "" {
		t.Errorf("round trip mismatch (-want +got):\n%s", diff)
	}
}

func record(t *testing.T) *biometric.Record {
	t.Helper()
	data, err := minutiae().MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	r := &biometric.Record{
		Header: biometric.Header{
			SecurityOptions: biometric.SecuritySigned,
			FormatOwner:     biometric.OwnerINCITS, FormatType: biometric.FormatMinutiae,
			Created:   time.Date(2005, 12, 15, 17, 35, 30, 0, time.UTC),
			ValidFrom: time.Date(2005, 12, 15, 17, 35, 30, 0, time.UTC), ValidUntil: time.Date(2017, 12, 15, 0, 0, 0, 0, time.UTC),
			Type: biometric.TypeFingerprint, DataType: 0b10000000, Quality: 80, Creator: "Agency",
		},
		Data: data,
	}
	r.Header.FASCN[0] = 0xD4
	return r
}

// SP 800-76-2 table 14: 88 bytes, and note 4's example date, 17:35:30
// December 15, 2005: 14 05 0C 0F 11 23 1E 5A.
func TestCBEFFHeader(t *testing.T) {
	r := record(t)
	r.SignatureBlock = []byte("signature")
	b, err := r.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if biometric.HeaderLength != 88 {
		t.Errorf("HeaderLength = %d", biometric.HeaderLength)
	}
	if created := b[12:20]; !bytes.Equal(created, []byte{0x14, 0x05, 0x0C, 0x0F, 0x11, 0x23, 0x1E, 0x5A}) {
		t.Errorf("the creation date is % X", created)
	}
	if b[0] != 0x03 || b[1] != biometric.SecuritySigned || int(binary.BigEndian.Uint16(b[6:])) != len("signature") {
		t.Errorf("% X", b[:8])
	}
	got, err := biometric.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if got.Header != r.Header || !bytes.Equal(got.SignatureBlock, r.SignatureBlock) {
		t.Errorf("Parse = %+v", got.Header)
	}
	signed, err := got.Signed()
	if err != nil || !bytes.Equal(signed, b[:len(b)-len("signature")]) {
		t.Errorf("Signed = % X, %v", signed, err)
	}
	m, err := got.Minutiae()
	if err != nil || len(m.Views) != 2 {
		t.Errorf("Minutiae = %+v, %v", m, err)
	}
	if _, err := got.Facial(); !errors.Is(err, biometric.ErrMalformed) {
		t.Errorf("a minutiae record read as a face: %v", err)
	}
}

// Table 14 note 3: the header holds the signature's length, so the signature
// is made again until it signs its own length.
func TestSignSettlesTheSignaturesLength(t *testing.T) {
	r := record(t)
	calls := 0
	err := r.Sign(func(content []byte) ([]byte, error) {
		calls++
		if got := int(binary.BigEndian.Uint16(content[6:])); calls > 1 && got != 70 {
			t.Errorf("signed for a signature of %d bytes", got)
		}
		return make([]byte, 70), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 || len(r.SignatureBlock) != 70 {
		t.Errorf("%d calls, a signature of %d bytes", calls, len(r.SignatureBlock))
	}
}

func TestBIT(t *testing.T) {
	in := &biometric.BIT{Reference: 0x96, Header: biometric.BHT{
		Type: 0x08, Subtype: 0x05, FormatOwner: 0x0101, FormatType: 0x0005,
		Parameters: &biometric.MatchingParameters{Minutiae: [2]byte{12, 60}, Order: 0x01},
	}}
	b, err := in.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	// SP 800-76-2 table 7.
	if !bytes.HasPrefix(b, []byte{0x83, 0x01, 0x96, 0xA1}) {
		t.Errorf("% X", b)
	}
	out, err := biometric.ParseBIT(b)
	if err != nil {
		t.Fatalf("ParseBIT: %v", err)
	}
	if diff := cmp.Diff(in, out); diff != "" {
		t.Errorf("ParseBIT mismatch (-want +got):\n%s", diff)
	}
}

func TestMalformedRecords(t *testing.T) {
	r := record(t)
	b, err := r.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string][]byte{
		"short":          b[:50],
		"another patron": append([]byte{0x02}, b[1:]...),
		"trailing":       append(bytes.Clone(b), 0),
	} {
		if _, err := biometric.Parse(bad); !errors.Is(err, biometric.ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := biometric.ParseMinutiae([]byte("FMR\x00 21\x00")); !errors.Is(err, biometric.ErrMalformed) {
		t.Errorf("another version: %v", err)
	}
}

func TestDateAndBoundsValidation(t *testing.T) {
	r := record(t)
	b, err := r.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	// CreationDate sits at offset 18..25 in the 88-byte CBEFF header:
	// [0]=century, [1]=year(0..99), [2]=month, [3]=day, [4]=hour, [5]=min, [6]=sec, [7]=0x5A.
	for name, patch := range map[string]func([]byte){
		"year offset 100": func(d []byte) { d[18+1] = 100 },
		"minute 60":       func(d []byte) { d[18+5] = 60 },
		"second 60":       func(d []byte) { d[18+6] = 60 },
	} {
		bad := bytes.Clone(b)
		patch(bad)
		if _, err := biometric.Parse(bad); !errors.Is(err, biometric.ErrMalformed) {
			t.Errorf("%s: Parse = %v, want ErrMalformed", name, err)
		}
	}

	if _, err := biometric.ParseBIT([]byte{0xFF, 0xFF}); !errors.Is(err, biometric.ErrMalformed) {
		t.Errorf("ParseBIT garbage = %v, want ErrMalformed", err)
	}

	tooManyMinutiae := &biometric.Minutiae{
		Views: []biometric.FingerView{{Minutiae: make([]biometric.Minutia, 256)}},
	}
	if _, err := tooManyMinutiae.MarshalBinary(); !errors.Is(err, biometric.ErrMalformed) {
		t.Errorf("256 minutiae: %v, want ErrMalformed", err)
	}
	tooManyViews := &biometric.Minutiae{
		Views: make([]biometric.FingerView, 256),
	}
	if _, err := tooManyViews.MarshalBinary(); !errors.Is(err, biometric.ErrMalformed) {
		t.Errorf("256 views: %v, want ErrMalformed", err)
	}
}

func FuzzParse(f *testing.F) {
	r := &biometric.Record{Data: []byte("data"), SignatureBlock: []byte("sig")}
	b, _ := r.MarshalBinary()
	f.Add(b)
	f.Fuzz(func(_ *testing.T, b []byte) {
		r, err := biometric.Parse(b)
		if err != nil {
			return
		}
		_, _ = r.Minutiae()
		_, _ = r.Facial()
		_, _ = r.Iris()
	})
}

func FuzzParseRecords(f *testing.F) {
	m, _ := minutiae().MarshalBinary()
	f.Add(m)
	for _, b := range facialAndIris() {
		f.Add(b)
	}
	f.Fuzz(func(_ *testing.T, b []byte) {
		_, _ = biometric.ParseMinutiae(b)
		_, _ = biometric.ParseFacial(b)
		_, _ = biometric.ParseIris(b)
	})
}

// facialAndIris are a facial record and an iris record, each of one image.
func facialAndIris() [][]byte {
	face, _ := (&biometric.Facial{Images: []biometric.FacialImage{{DataType: biometric.ImageJPEG2000, Image: []byte("face")}}}).MarshalBinary()
	iris, _ := (&biometric.Iris{Images: []biometric.IrisImage{{ImageFormat: biometric.ImageFormatJPEG2000, Image: []byte("iris")}}}).MarshalBinary()
	return [][]byte{face, iris}
}

// A facial image block, or an iris representation, whose length is less than
// its own header's is malformed, and does not panic: a card's biometric is
// read from what the card sends.
func TestABlockShorterThanItsHeader(t *testing.T) {
	for i, b := range facialAndIris() {
		// The block's length is the 4 bytes that give the length of the rest
		// of the record, the one block's.
		at := -1
		for k := 8; k+4 <= len(b); k++ {
			if int(binary.BigEndian.Uint32(b[k:])) == len(b)-k {
				at = k
			}
		}
		if at < 0 {
			t.Fatalf("record %d: no block length found", i)
		}
		bad := bytes.Clone(b)
		binary.BigEndian.PutUint32(bad[at:], 4)
		for _, parse := range []func([]byte) error{
			func(b []byte) error { _, err := biometric.ParseFacial(b); return err },
			func(b []byte) error { _, err := biometric.ParseIris(b); return err },
		} {
			if err := parse(bad); err == nil {
				t.Errorf("record %d with a 4-byte block parsed", i)
			}
		}
	}
}
