package piv_test

import (
	"crypto"
	"errors"
	"testing"
	"time"

	"github.com/smartcard-go/cms"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/biometric"
)

func facialRecord(t *testing.T) *biometric.Record {
	t.Helper()
	data, err := (&biometric.Facial{Images: []biometric.FacialImage{{ImageType: 1, DataType: biometric.ImageJPEG2000, Image: []byte("face")}}}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return &biometric.Record{
		Header: biometric.Header{
			FormatOwner: biometric.OwnerINCITS, FormatType: biometric.FormatFacial, Type: biometric.TypeFacial,
			Created: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Quality: -2, Creator: "Agency",
		},
		Data: data,
	}
}

func signedCHUID(t *testing.T, is issuer) piv.CHUID {
	t.Helper()
	ch := newCHUID()
	ch.FASCN[0] = 0xD4
	ch, err := ch.Signed(is.cert, is.key, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return ch
}

// FIPS 201-3 §4.2.3.2: signed with the CHUID's key, the record leaves the
// certificate out; with another, it carries it.
func TestABiometricRecordVerifies(t *testing.T) {
	is := newIssuer(t)
	chuid := signedCHUID(t, is)
	for name, signer := range map[string]issuer{"the CHUID's key": is, "a key of its own": newIssuerUnder(t, is)} {
		r := facialRecord(t)
		if err := piv.SignBiometric(r, chuid, signer.cert, signer.key, crypto.SHA256); err != nil {
			t.Fatal(err)
		}
		sd, err := cms.Parse(r.SignatureBlock)
		if err != nil {
			t.Fatal(err)
		}
		if same := signer.cert.Equal(is.cert); same != (len(sd.Certificates) == 0) {
			t.Errorf("%s: %d certificates", name, len(sd.Certificates))
		}
		raw, err := r.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		got, err := (piv.FacialImage{Record: raw}).VerifySignature(chuid, is.verify)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !got.Equal(signer.cert) {
			t.Errorf("%s: signed by %v", name, got.Subject)
		}
	}
}

// newIssuerUnder is another content signer under is's CA.
func newIssuerUnder(t *testing.T, is issuer) issuer {
	t.Helper()
	other := is
	other.cert, other.key = is.contentSigner(t)
	return other
}

func TestABiometricRecordIsBoundToItsCard(t *testing.T) {
	is := newIssuer(t)
	chuid := signedCHUID(t, is)
	r := facialRecord(t)
	if err := piv.SignBiometric(r, chuid, is.cert, is.key, crypto.SHA256); err != nil {
		t.Fatal(err)
	}
	raw, err := r.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	other := signedCHUID(t, is)
	other.CardUUID[1] = 0x99 // another card, same issuer
	other, err = other.Signed(is.cert, is.key, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (piv.FacialImage{Record: raw}).VerifySignature(other, is.verify); !errors.Is(err, piv.ErrSignature) {
		t.Errorf("another card's CHUID: %v, want ErrSignature", err)
	}
	if _, err := (piv.Fingerprints{Record: raw}).VerifySignature(chuid, is.verify); !errors.Is(err, piv.ErrSignature) {
		t.Errorf("a face as fingerprints: %v, want ErrSignature", err)
	}
	raw[biometric.HeaderLength+20] ^= 0xFF // the image
	if _, err := (piv.FacialImage{Record: raw}).VerifySignature(chuid, is.verify); !errors.Is(err, piv.ErrSignature) {
		t.Errorf("a changed image: %v, want ErrSignature", err)
	}
}

func TestReadABiometricRecordFromTheCard(t *testing.T) {
	is := newIssuer(t)
	chuid := signedCHUID(t, is)
	r := facialRecord(t)
	if err := piv.SignBiometric(r, chuid, is.cert, is.key, crypto.SHA256); err != nil {
		t.Fatal(err)
	}
	raw, err := r.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	card := issuedCardWith(t, chuid, piv.FacialImage{Record: raw})
	c := selected(t, card)
	if err := c.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte("123456")); err != nil {
		t.Fatal(err)
	}
	face, err := c.Get[piv.FacialImage](t.Context())
	if err != nil {
		t.Fatal(err)
	}
	rec, err := face.CBEFF()
	if err != nil {
		t.Fatal(err)
	}
	f, err := rec.Facial()
	if err != nil || string(f.Images[0].Image) != "face" {
		t.Errorf("Facial = %+v, %v", f, err)
	}
	got, err := c.CHUID(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := face.VerifySignature(*got, is.verify); err != nil {
		t.Error(err)
	}
}
