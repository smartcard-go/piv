package piv

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"iter"

	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv/internal/wire"
)

// maxCertificate bounds a decompressed certificate, so that a card cannot have
// a reader inflate one without end.
const maxCertificate = 1 << 20

// StoredCertificate reads slot s's certificate object as stored on the card,
// including whether it is gzip-compressed and any MSCUID. A slot without one
// fails with an error matching [ErrNotFound].
func (c *Card) StoredCertificate(ctx context.Context, s Slot) (*StoredCertificate, error) {
	object, ok := s.CertificateObject()
	if !ok {
		return nil, errorf("%w: %v is not a key slot", ErrNotForSlot, s)
	}
	value, err := c.Object(ctx, object)
	if err != nil {
		return nil, err
	}
	stored, err := ParseStoredCertificate(value)
	if err != nil {
		return nil, errorf("object %v: %w", object, err)
	}
	return stored, nil
}

// Certificate is the certificate in slot s. A slot without one fails with an
// error matching [ErrNotFound].
func (c *Card) Certificate(ctx context.Context, s Slot) (*x509.Certificate, error) {
	stored, err := c.StoredCertificate(ctx, s)
	if err != nil {
		return nil, err
	}
	cert, err := stored.Certificate()
	if err != nil {
		object, _ := s.CertificateObject()
		return nil, errorf("object %v: %w", object, err)
	}
	return cert, nil
}

// SlotCertificate is a slot and the certificate in it.
type SlotCertificate struct {
	Slot        Slot
	Certificate *x509.Certificate
}

// Certificates ranges over the slots that hold a certificate, in the order of
// [Slots]. Empty slots are passed over; any other failure is yielded, and ends
// the sequence.
func (c *Card) Certificates(ctx context.Context) iter.Seq2[SlotCertificate, error] {
	return func(yield func(SlotCertificate, error) bool) {
		for s := range Slots() {
			cert, err := c.Certificate(ctx, s)
			switch {
			case errors.Is(err, ErrNotFound):
				continue
			case err != nil:
				yield(SlotCertificate{Slot: s}, err)
				return
			}
			if !yield(SlotCertificate{Slot: s, Certificate: cert}, nil) {
				return
			}
		}
	}
}

// StoredCertificate is a certificate object as the card holds it, SP
// 800-73-5 part 1 table 11 and the like: the certificate, compressed or not,
// and the MSCUID a card may keep beside it. [Card.Certificate] reads the
// certificate itself; this is for a program that shows how it is stored.
type StoredCertificate struct {
	Data       []byte // 70: the certificate's DER, gzip-compressed where Compressed
	Compressed bool   // 71: CertInfo's compression bit
	MSCUID     []byte // 72: where the card has one
}

// ParseStoredCertificate reads a certificate object's value, as
// [Card.Object] returns it. One without a certificate fails with
// [ErrEmpty].
func ParseStoredCertificate(value []byte) (*StoredCertificate, error) {
	var w wire.Certificate
	if err := tlv.Unmarshal(value, &w); errors.Is(err, tlv.ErrMissing) {
		return nil, errorf("a certificate object: %w", ErrEmpty)
	} else if err != nil {
		return nil, errorf("a certificate object: %w", err)
	}
	if len(w.Certificate) == 0 {
		return nil, errorf("a certificate object: %w", ErrEmpty)
	}
	return &StoredCertificate{
		Data:       clone(w.Certificate),
		Compressed: w.CertInfo&wire.CertInfoCompressed != 0,
		MSCUID:     clone(w.MSCUID),
	}, nil
}

// Certificate is the certificate, inflated where it is compressed, SP
// 800-73-5 part 1 Appendix A.
func (s *StoredCertificate) Certificate() (*x509.Certificate, error) {
	cert, err := certificateOf(s.Data, s.Compressed)
	if err != nil {
		return nil, errorf("%w", err)
	}
	return cert, nil
}

// parseCertificate reads a certificate object: the certificate, and its
// CertInfo, which says whether it is gzip-compressed.
func parseCertificate(value []byte) (*x509.Certificate, error) {
	s, err := ParseStoredCertificate(value)
	if err != nil {
		return nil, err
	}
	return s.Certificate()
}

// certificateOf is the certificate in der, inflated where compressed, SP
// 800-73-5 part 1 Appendix A.
func certificateOf(der []byte, compressed bool) (*x509.Certificate, error) {
	if len(der) == 0 {
		return nil, errorf("%w", ErrEmpty)
	}
	if compressed {
		var err error
		if der, err = gunzip(der); err != nil {
			return nil, errorf("the compressed certificate: %w", err)
		}
	}
	return x509.ParseCertificate(der)
}

func gunzip(b []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	der, err := io.ReadAll(io.LimitReader(zr, maxCertificate+1))
	if err != nil {
		return nil, err
	}
	if len(der) > maxCertificate {
		return nil, errorf("it inflates past %d bytes", maxCertificate)
	}
	return der, zr.Close()
}
