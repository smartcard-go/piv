package piv

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/asn1"

	"github.com/smartcard-go/cms"

	"github.com/smartcard-go/piv/biometric"
)

// OIDEntryUUID is RFC 4530's entryUUID attribute, which a biometric record's
// signature carries with the card's UUID, SP 800-76-2 §9.3.
var OIDEntryUUID = asn1.ObjectIdentifier{1, 3, 6, 1, 1, 16, 4}

// CBEFF reads the record, the CBEFF header, data block and signature block of
// SP 800-76-2 §9.
func (f Fingerprints) CBEFF() (*biometric.Record, error) { return parseCBEFF(f.Record) }

// CBEFF reads the record.
func (f FacialImage) CBEFF() (*biometric.Record, error) { return parseCBEFF(f.Record) }

// CBEFF reads the record.
func (i IrisImages) CBEFF() (*biometric.Record, error) { return parseCBEFF(i.Record) }

func parseCBEFF(raw []byte) (*biometric.Record, error) {
	r, err := biometric.Parse(raw)
	if err != nil {
		return nil, errorf("%w", err)
	}
	return r, nil
}

// VerifySignature checks the record's signature as SP 800-76-2 §9.3 and FIPS
// 201-3 §4.2.3.2 have it, against the card's CHUID: see [verifyBiometric].
func (f Fingerprints) VerifySignature(chuid CHUID, opts x509.VerifyOptions) (*x509.Certificate, error) {
	return verifyBiometric(f.Record, biometric.TypeFingerprint, chuid, opts)
}

// VerifySignature checks the record's signature: see [Fingerprints.VerifySignature].
func (f FacialImage) VerifySignature(chuid CHUID, opts x509.VerifyOptions) (*x509.Certificate, error) {
	return verifyBiometric(f.Record, biometric.TypeFacial, chuid, opts)
}

// VerifySignature checks the record's signature: see [Fingerprints.VerifySignature].
func (i IrisImages) VerifySignature(chuid CHUID, opts x509.VerifyOptions) (*x509.Certificate, error) {
	return verifyBiometric(i.Record, biometric.TypeIris, chuid, opts)
}

// verifyBiometric checks a CBEFF record of modality t, and returns the
// certificate that signed it:
//
//   - its header says it is signed, and of modality t, and holds the CHUID's
//     FASC-N;
//   - its signature block is a SignedData of version 3, eContentType
//     id-PIV-biometricObject, over the header and data block, its content
//     omitted, one signer named by issuer and serial number;
//   - signed attributes with the message digest, the pivFASC-N and
//     entryUUID of the CHUID's FASC-N and card UUID, and the pivSigner-DN;
//   - the signer the CHUID's, verified under opts, where the certificate is
//     left out, or else the one certificate it holds, a content signing
//     certificate valid under opts.
func verifyBiometric(raw []byte, t biometric.Type, chuid CHUID, opts x509.VerifyOptions) (*x509.Certificate, error) {
	r, err := biometric.Parse(raw)
	if err != nil {
		return nil, errorf("%w: %w", ErrSignature, err)
	}
	switch {
	case r.Header.SecurityOptions != biometric.SecuritySigned && r.Header.SecurityOptions != biometric.SecuritySignedEncrypted:
		return nil, errorf("%w: security options %#02x say it is not signed", ErrSignature, r.Header.SecurityOptions)
	case r.Header.Type != t:
		return nil, errorf("%w: a record of biometric type %06X, not %06X", ErrSignature, r.Header.Type, t)
	case !bytes.Equal(r.Header.FASCN[:], chuid.FASCN):
		return nil, errorf("%w: the record's FASC-N is not the CHUID's", ErrSignature)
	}
	chuidSigner, _, err := chuid.VerifySignature(opts)
	if err != nil {
		return nil, errorf("the CHUID: %w", err)
	}
	content, err := r.Signed()
	if err != nil {
		return nil, errorf("%w: %w", ErrSignature, err)
	}
	signer, _, err := verifyProfile(r.SignatureBlock, OIDBiometricObject, [][]byte{content}, []*x509.Certificate{chuidSigner}, opts,
		func(s *cms.SignerInfo) error {
			if err := attributeIs(s, OIDFASCN, chuid.FASCN); err != nil {
				return err
			}
			return attributeIs(s, OIDEntryUUID, chuid.CardUUID[:])
		})
	return signer, err
}

// attributeIs checks that s's signed attribute of type t is the OCTET
// STRING want.
func attributeIs(s *cms.SignerInfo, t asn1.ObjectIdentifier, want []byte) error {
	a, ok := s.Attribute(t)
	if !ok {
		return errorf("no %v attribute", t)
	}
	var got []byte
	if err := a.Unmarshal(&got); err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return errorf("the %v attribute is not the CHUID's", t)
	}
	return nil
}

// SignBiometric signs r, a CBEFF record of the card whose CHUID is chuid, as
// SP 800-76-2 §9.3 has it: the header's FASC-N set to the CHUID's, and a
// signature block over the header and data block with the pivFASC-N,
// entryUUID and pivSigner-DN attributes. Where key is the CHUID's content
// signing key, the certificate is left out, as FIPS 201-3 §4.2.3.2 has it;
// otherwise cert goes in.
func SignBiometric(r *biometric.Record, chuid CHUID, cert *x509.Certificate, key crypto.Signer, h crypto.Hash) error {
	if r == nil {
		return errorf("sign biometric: nil record")
	}
	if len(chuid.FASCN) != fascnLength {
		return errorf("%w: a CHUID with a FASC-N of %d bytes, not %d", ErrLength, len(chuid.FASCN), fascnLength)
	}
	copy(r.Header.FASCN[:], chuid.FASCN)
	if r.Header.SecurityOptions == 0 {
		r.Header.SecurityOptions = biometric.SecuritySigned
	}
	fascn, err := cms.NewAttribute(OIDFASCN, chuid.FASCN)
	if err != nil {
		return errorf("sign biometric: %w", err)
	}
	entry, err := cms.NewAttribute(OIDEntryUUID, chuid.CardUUID[:])
	if err != nil {
		return errorf("sign biometric: %w", err)
	}
	omit := false
	if sd, err := cms.Parse(chuid.Signature); err == nil && len(sd.Certificates) == 1 {
		omit = sd.Certificates[0].Equal(cert)
	}
	if err := r.Sign(func(content []byte) ([]byte, error) {
		return signProfile(content, OIDBiometricObject, cert, key, h, omit, []cms.Attribute{fascn, entry})
	}); err != nil {
		return errorf("sign biometric: %w", err)
	}
	return nil
}
