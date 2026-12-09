package piv

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"

	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/iso7816/tlv"
)

// The PIV object identifiers of FIPS 201-3 Appendix B.
var (
	// OIDCHUIDSecurityObject is the eContentType of the CHUID's signature,
	// table B-1.
	OIDCHUIDSecurityObject = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 6, 1}

	// OIDBiometricObject is the eContentType of a biometric record's
	// signature, table B-1.
	OIDBiometricObject = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 6, 2}

	// OIDSignerDN is the pivSigner-DN attribute: the subject of the
	// certificate that signed, table B-2.
	OIDSignerDN = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 6, 5}

	// OIDFASCN is the pivFASC-N attribute, table B-2.
	OIDFASCN = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 6, 6}

	// OIDContentSigning is the extended key usage of a content signing
	// certificate, id-PIV-content-signing, table B-3.
	OIDContentSigning = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 6, 7}

	// OIDCardAuth is the extended key usage of a card authentication
	// certificate, id-PIV-cardAuth, table B-3.
	OIDCardAuth = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 6, 8}

	// OIDPIVIContentSigning is the extended key usage the Federal PKI's
	// PIV-I profile gives a content signing certificate,
	// id-fpki-pivi-content-signing: taken as OIDContentSigning is.
	OIDPIVIContentSigning = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 8, 7}
)

// ErrSignature is a signature on a data object that is not as SP 800-73-5
// part 1 §3.1.2.1 and FIPS 201-3 §4.2.1 have it, or that does not verify.
var ErrSignature = errors.New("piv: the object's signature does not hold")

// errUnsigned is an object with no signature to check.
var errUnsigned = fmt.Errorf("%w: the object is not signed", ErrSignature)

// signedContent is what the signature of an object signs: its elements,
// each with its tag and length as the card holds them, without those tagged
// drop, and without the padding ISO/IEC 7816-4 allows between them.
func signedContent(value []byte, drop ...tlv.Tag) ([]byte, error) {
	var out []byte
	for b := trimPadding(value); len(b) > 0; b = trimPadding(b) {
		obj, rest, err := tlv.Decode(b)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(drop, obj.Tag) {
			out = append(out, b[:len(b)-len(rest)]...)
		}
		b = rest
	}
	return out, nil
}

// trimPadding is b after the 00 and FF bytes that may pad between elements.
func trimPadding(b []byte) []byte { return bytes.TrimLeft(b, "\x00\xff") }

// VerifySignature checks the CHUID's issuer asymmetric signature, as SP
// 800-73-5 part 1 §3.1.2.1 has it, and returns the content signing
// certificate that made it, with its chains to opts.Roots:
//
//   - a SignedData of version 3, whose eContentType is
//     id-PIV-CHUIDSecurityObject, its content omitted;
//   - one certificate, and one signer, named by issuer and serial number;
//   - signed attributes with the message digest, and the pivSigner-DN, the
//     certificate's subject;
//   - a certificate asserting id-PIV-content-signing, or the PIV-I profile's
//     id-fpki-pivi-content-signing, valid under opts.
//
// What is signed is the CHUID's contents without the signature, FIPS 201-3
// table B-1. Whether that takes in the error detection code, an element of
// no value after the signature, the standards leave open, so both are
// tried. A CHUID that is not signed fails with [ErrSignature], as does one
// whose fields are not those of its Raw value, so that what the signature
// vouches for is what the fields say.
func (c CHUID) VerifySignature(opts x509.VerifyOptions) (signer *x509.Certificate, chains [][]*x509.Certificate, err error) { //nolint:gocritic // a value receiver, as a DataObject has
	if len(c.Signature) == 0 {
		return nil, nil, errUnsigned
	}
	value := c.Raw
	if value == nil {
		if value, err = c.MarshalBinary(); err != nil {
			return nil, nil, err
		}
	} else if err := c.matchesRaw(); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrSignature, err)
	}
	var contents [][]byte
	for _, drop := range [][]tlv.Tag{{tagCHUIDSignature}, {tagCHUIDSignature, tagErrorDetection}} {
		content, err := signedContent(value, drop...)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %w", ErrSignature, err)
		}
		contents = append(contents, content)
	}
	return verifyProfile(c.Signature, OIDCHUIDSecurityObject, contents, nil, opts, nil)
}

// matchesRaw reports whether c's fields are those its Raw value holds.
func (c CHUID) matchesRaw() error { //nolint:gocritic // a value receiver, as a DataObject has
	r, err := parseCHUID(c.Raw)
	switch {
	case err != nil:
		return fmt.Errorf("the CHUID's raw value: %w", err)
	case !bytes.Equal(c.FASCN, r.FASCN), c.CardUUID != r.CardUUID, c.CardholderUUID != r.CardholderUUID,
		!c.Expiry.Equal(r.Expiry), !bytes.Equal(c.Signature, r.Signature):
		return errors.New("the CHUID's fields are not those of its raw value, which the signature signs")
	}
	return nil
}

// The CHUID's signature and every object's error detection code, part 1
// tables 10 to 44.
const (
	tagCHUIDSignature tlv.Tag = 0x3E
	tagErrorDetection tlv.Tag = 0xFE
)

// verifyProfile checks a detached SignedData of contentType over one of
// contents, as part 1 §3.1.2.1 profiles it, and the signer's certificate
// against opts. extra are certificates the signer's may be, where the
// SignedData leaves it out, as a biometric record's signed with the CHUID's
// key does; check, where not nil, checks the signer's further attributes.
func verifyProfile(der []byte, contentType asn1.ObjectIdentifier, contents [][]byte, extra []*x509.Certificate, opts x509.VerifyOptions,
	check func(*cms.SignerInfo) error,
) (signer *x509.Certificate, chains [][]*x509.Certificate, err error) {
	sd, err := cms.Parse(der)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrSignature, err)
	}
	switch {
	case sd.Version != 3:
		return nil, nil, fmt.Errorf("%w: a SignedData of version %d, not 3", ErrSignature, sd.Version)
	case !sd.ContentType.Equal(contentType):
		return nil, nil, fmt.Errorf("%w: content of type %v, not %v", ErrSignature, sd.ContentType, contentType)
	case sd.Content != nil:
		return nil, nil, fmt.Errorf("%w: the content is in the signature, not omitted", ErrSignature)
	case len(sd.Signers) != 1:
		return nil, nil, fmt.Errorf("%w: %d signers, not one", ErrSignature, len(sd.Signers))
	case len(sd.Certificates) > 1 || (len(sd.Certificates) == 0 && len(extra) == 0):
		return nil, nil, fmt.Errorf("%w: %d certificates, not one", ErrSignature, len(sd.Certificates))
	case sd.Signers[0].Issuer == nil:
		return nil, nil, fmt.Errorf("%w: a signer not named by issuer and serial number", ErrSignature)
	}

	for _, content := range contents {
		var signers []*x509.Certificate
		if signers, err = sd.Verify(cms.VerifyOptions{Content: content, Certificates: extra}); err == nil {
			signer = signers[0]
			break
		}
	}
	if signer == nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrSignature, err)
	}

	dn, ok := sd.Signers[0].Attribute(OIDSignerDN)
	if !ok {
		return nil, nil, fmt.Errorf("%w: no pivSigner-DN attribute", ErrSignature)
	}
	if len(dn.Values) != 1 || !bytes.Equal(dn.Values[0].FullBytes, signer.RawSubject) {
		return nil, nil, fmt.Errorf("%w: the pivSigner-DN is not the signer's subject", ErrSignature)
	}
	if check != nil {
		if err := check(sd.Signers[0]); err != nil {
			return nil, nil, fmt.Errorf("%w: %w", ErrSignature, err)
		}
	}
	if chains, err = verifyContentSigner(signer, opts); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrSignature, err)
	}
	return signer, chains, nil
}

// verifyContentSigner checks that cert is for content signing, asserting
// id-PIV-content-signing or PIV-I's, and validates its path with opts.
func verifyContentSigner(cert *x509.Certificate, opts x509.VerifyOptions) ([][]*x509.Certificate, error) {
	if !slices.ContainsFunc(cert.UnknownExtKeyUsage, func(u asn1.ObjectIdentifier) bool {
		return u.Equal(OIDContentSigning) || u.Equal(OIDPIVIContentSigning)
	}) {
		return nil, errors.New("the signer's certificate asserts neither id-PIV-content-signing nor PIV-I's id-fpki-pivi-content-signing")
	}
	if opts.KeyUsages == nil {
		opts.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny} // id-PIV-content-signing is checked above
	}
	chains, err := cert.Verify(opts)
	if err != nil {
		return nil, fmt.Errorf("the content signing certificate: %w", err)
	}
	return chains, nil
}

// Signed is the CHUID signed by its issuer, as SP 800-73-5 part 1 §3.1.2.1
// and FIPS 201-3 have it: a detached SignedData of version 3 over its
// contents without the signature, with h as the digest, the pivSigner-DN
// attribute, and cert, a content signing certificate, in it. key is cert's
// private key: in memory, or on a card. The signed CHUID's Raw is its value,
// signature included.
func (c CHUID) Signed(cert *x509.Certificate, key crypto.Signer, h crypto.Hash) (CHUID, error) { //nolint:gocritic // a value receiver, as a DataObject has
	c.Signature, c.Raw = nil, nil
	value, err := c.MarshalBinary()
	if err != nil {
		return CHUID{}, err
	}
	content, err := signedContent(value, tagCHUIDSignature)
	if err != nil {
		return CHUID{}, err
	}
	if c.Signature, err = signProfile(content, OIDCHUIDSecurityObject, cert, key, h, false, nil); err != nil {
		return CHUID{}, err
	}
	if c.Raw, err = c.MarshalBinary(); err != nil {
		return CHUID{}, err
	}
	return c, nil
}

// signProfile makes a detached SignedData of content, as part 1 §3.1.2.1
// profiles it, with attrs among its signed attributes. omit leaves the
// certificate out, as a biometric record signed with the CHUID's key does.
func signProfile(content []byte, contentType asn1.ObjectIdentifier, cert *x509.Certificate, key crypto.Signer, h crypto.Hash, omit bool, attrs []cms.Attribute) ([]byte, error) {
	dn, err := cms.NewAttribute(OIDSignerDN, asn1.RawValue{FullBytes: cert.RawSubject})
	if err != nil {
		return nil, err
	}
	sig, err := cms.Sign(content, cert, key, cms.SignOptions{
		ContentType:      contentType,
		Hash:             h,
		Detached:         true,
		Attributes:       append([]cms.Attribute{dn}, attrs...),
		OmitCertificates: omit,
	})
	if err != nil {
		return nil, fmt.Errorf("piv: sign: %w", err)
	}
	return sig, nil
}
