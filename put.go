package piv

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv/internal/wire"
)

// PutObject replaces a data object's value with PUT DATA, as SP 800-73-5 part
// 2 §3.3.1 has it: the Discovery Object and the BIT Group Template in their
// own tags, every other in 53. An empty value leaves the object empty, which
// [Card.Object] reports as [ErrEmpty].
//
// The card wants the administrator authenticated, with
// [Card.AuthenticateAdministrator]; without, PUT DATA fails with
// [ErrSecurityNotSatisfied].
func (c *Card) PutObject(ctx context.Context, object Tag, value []byte) error {
	var data []byte
	if w := wrapper(object); w != wire.TagData {
		data = tlv.Append(nil, w, value)
	} else {
		var err error
		if data, err = tlv.Marshal(wire.PutData{Tag: tagBytes(object), Data: value}); err != nil {
			return errorf("put object %v: %w", object, err)
		}
	}
	cmd := iso7816.Command{INS: wire.INSPutData, P1: wire.GetDataP1, P2: wire.GetDataP2, Data: data}
	if object == ObjectDiscovery {
		*c.primary = primaryPIN{} // PrimaryPIN reads it again
	}
	if _, err := c.ch.Send(ctx, cmd); err != nil {
		return errorf("put object %v: %w", object, err)
	}
	return nil
}

// PutCertificate puts cert in slot s, as a certificate object of SP 800-73-5
// part 1 table 11 and the like.
func (c *Card) PutCertificate(ctx context.Context, s Slot, cert *x509.Certificate) error {
	if cert == nil {
		return errorf("put certificate in %v: nil certificate", s)
	}
	return c.putCertificate(ctx, s, cert.Raw, 0)
}

// PutCompressedCertificate puts cert in slot s compressed with gzip, with the
// CertInfo bit that says so set, for a certificate too large for the card.
func (c *Card) PutCompressedCertificate(ctx context.Context, s Slot, cert *x509.Certificate) error {
	if cert == nil {
		return errorf("put certificate in %v: nil certificate", s)
	}
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if _, err := zw.Write(cert.Raw); err != nil {
		return errorf("put certificate in %v: %w", s, err)
	}
	if err := zw.Close(); err != nil {
		return errorf("put certificate in %v: %w", s, err)
	}
	return c.putCertificate(ctx, s, b.Bytes(), wire.CertInfoCompressed)
}

func (c *Card) putCertificate(ctx context.Context, s Slot, der []byte, info byte) error {
	object, ok := s.CertificateObject()
	if !ok {
		return errorf("%w: %v is not a key slot", ErrNotForSlot, s)
	}
	value, err := tlv.Marshal(wire.Certificate{Certificate: der, CertInfo: info, ErrorDetection: wire.Request})
	if err != nil {
		return errorf("put certificate in %v: %w", s, err)
	}
	return c.PutObject(ctx, object, value)
}

// DeleteCertificate empties slot s's certificate object.
func (c *Card) DeleteCertificate(ctx context.Context, s Slot) error {
	object, ok := s.CertificateObject()
	if !ok {
		return errorf("%w: %v is not a key slot", ErrNotForSlot, s)
	}
	return c.PutObject(ctx, object, nil)
}
