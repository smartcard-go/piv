package piv

import (
	"bytes"
	"compress/gzip"
	"errors"
	"testing"

	"github.com/smartcard-go/iso7816/tlv"
)

func parseCertificate(value []byte) error {
	s, err := ParseStoredCertificate(value)
	if err != nil {
		return err
	}
	_, err = s.Certificate()
	return err
}

// A certificate that inflates past any certificate's size is refused, so that
// a card cannot have a reader inflate one without end.
func TestACompressionBombIsRefused(t *testing.T) {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if _, err := zw.Write(make([]byte, 2*maxCertificate)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	value := tlv.Append(nil, 0x70, b.Bytes())
	value = tlv.Append(value, 0x71, []byte{0x01})
	if err := parseCertificate(value); err == nil {
		t.Error("a certificate inflating to 2 MiB was accepted")
	}
}

func TestAnObjectWithoutACertificateIsEmpty(t *testing.T) {
	for _, value := range [][]byte{tlv.Append(nil, 0x71, []byte{0}), tlv.Append(nil, 0x70, nil)} {
		if err := parseCertificate(value); !errors.Is(err, ErrEmpty) {
			t.Errorf("% X: %v, want ErrEmpty", value, err)
		}
	}
}

func TestACHUIDNeedsAGUID(t *testing.T) {
	if err := new(CHUID).UnmarshalBinary(tlv.Append(nil, 0x35, []byte("20300101"))); err == nil {
		t.Error("a CHUID without a GUID was accepted")
	}
	if err := new(CHUID).UnmarshalBinary(tlv.Append(nil, 0x34, []byte{1, 2, 3})); err == nil {
		t.Error("a GUID of three bytes was accepted")
	}
}

// What a card answers is not in the program's hands: no parser may panic on it.
func FuzzParseApplication(f *testing.F) {
	f.Add([]byte{0x61, 0x11, 0x4F, 0x06, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x79, 0x07, 0x4F, 0x05, 0xA0, 0x00, 0x00, 0x03, 0x08})
	f.Fuzz(func(_ *testing.T, b []byte) { _, _ = parseApplication(b) })
}

func FuzzParseCertificate(f *testing.F) {
	f.Add(tlv.Append(tlv.Append(nil, 0x70, []byte{0x30, 0x00}), 0x71, []byte{0x01}))
	f.Fuzz(func(_ *testing.T, b []byte) { _ = parseCertificate(b) })
}

func FuzzParseCHUID(f *testing.F) {
	f.Add(tlv.Append(tlv.Append(nil, 0x34, make([]byte, 16)), 0x35, []byte("20300101")))
	f.Fuzz(func(_ *testing.T, b []byte) { _ = new(CHUID).UnmarshalBinary(b) })
}

func FuzzParseDiscovery(f *testing.F) {
	f.Add(tlv.Append(nil, 0x5F2F, []byte{0x40, 0x00}))
	f.Fuzz(func(_ *testing.T, b []byte) { _ = new(Discovery).UnmarshalBinary(b) })
}
