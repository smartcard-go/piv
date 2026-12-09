package main

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"os"
	"testing"

	j2k "github.com/smartcard-go/jpeg2000"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/biometric"
)

// TestBioExportPNG decodes a facial image in JPEG 2000 and writes it as PNG,
// every pixel as it was: the encoding is lossless.
func TestBioExportPNG(t *testing.T) {
	card := readers(t)
	face := image.NewRGBA(image.Rect(0, 0, 24, 32))
	for y := range 32 {
		for x := range 24 {
			face.Set(x, y, color.RGBA{R: uint8(x * 10), G: uint8(y * 8), B: uint8(x ^ y), A: 0xFF})
		}
	}
	var jp2 bytes.Buffer
	if err := j2k.Encode(&jp2, face, nil); err != nil {
		t.Fatal(err)
	}
	data, err := (&biometric.Facial{Images: []biometric.FacialImage{{ImageType: 1, DataType: biometric.ImageJPEG2000, Width: 24, Height: 32, Image: jp2.Bytes()}}}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := (&biometric.Record{Header: biometric.Header{FormatOwner: biometric.OwnerINCITS, FormatType: biometric.FormatFacial, Type: biometric.TypeFacial, Creator: "Agency"}, Data: data}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	card.Set(piv.FacialImage{Record: raw})
	t.Setenv("PIV_PIN", "123456")

	path := t.TempDir() + "/face.png"
	if _, err := execute(t, "biometrics", "export", "--png", "--out", path, "face"); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, err := png.Decode(f)
	if err != nil {
		t.Fatal(err)
	}
	if got.Bounds() != face.Bounds() {
		t.Fatalf("a PNG of %v, not %v", got.Bounds(), face.Bounds())
	}
	for y := range 32 {
		for x := range 24 {
			if r1, g1, b1, _ := got.At(x, y).RGBA(); color.RGBAModel.Convert(got.At(x, y)) != face.At(x, y) {
				t.Fatalf("pixel %d,%d is %d %d %d, not %v", x, y, r1>>8, g1>>8, b1>>8, face.At(x, y))
			}
		}
	}
	if _, err := execute(t, "biometrics", "export", "--png", "fingerprints"); err == nil {
		t.Error("the minutiae exported as PNG")
	}
}
