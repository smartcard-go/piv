package piv

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"iter"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv/internal/wire"
)

// maxCertificate bounds a decompressed certificate, so that a card cannot have
// a reader inflate one without end.
const maxCertificate = 1 << 20

// Certificate is the certificate in slot s. A slot without one fails with an
// error matching [iso7816.ErrFileNotFound].
func (c *Card) Certificate(ctx context.Context, s Slot) (*x509.Certificate, error) {
	object, ok := s.CertificateObject()
	if !ok {
		return nil, fmt.Errorf("%w: %v is not a key slot", ErrNotForSlot, s)
	}
	return c.Read(ctx, object, parseCertificate)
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
			case errors.Is(err, iso7816.ErrFileNotFound):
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

// parseCertificate reads a certificate object: the certificate, and its
// CertInfo, which says whether it is gzip-compressed.
func parseCertificate(value []byte) (*x509.Certificate, error) {
	var w wire.Certificate
	if err := tlv.Unmarshal(value, &w); errors.Is(err, tlv.ErrMissing) {
		return nil, ErrEmpty
	} else if err != nil {
		return nil, err
	}
	return certificateOf(w.Certificate, w.CertInfo)
}

// certificateOf is the certificate in der, inflated where its CertInfo says it
// is compressed, SP 800-73-5 part 1 Appendix A.
func certificateOf(der []byte, info byte) (*x509.Certificate, error) {
	if len(der) == 0 {
		return nil, ErrEmpty
	}
	if info&wire.CertInfoCompressed != 0 {
		var err error
		if der, err = gunzip(der); err != nil {
			return nil, fmt.Errorf("the compressed certificate: %w", err)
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
		return nil, fmt.Errorf("it inflates past %d bytes", maxCertificate)
	}
	return der, zr.Close()
}
