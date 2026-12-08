package piv

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // the intermediate CVC's subject identifier is SHA-1's, part 2 table 20
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"errors"
	"fmt"

	"github.com/smartcard-go/iso7816/tlv"
)

// CVC is a card verifiable certificate of SP 800-73-5 part 2 §4.1.5: the
// card's secure messaging CVC, CICC, of table 19, which vouches for its secure
// messaging key, or the intermediate CVC of table 20, which vouches for the
// key that signs CICC where the content signing certificate's key does not.
type CVC struct {
	// IssuerID, the Issuer Identification Number (42), is the leftmost 8
	// bytes of the signer's identifier: the content signing certificate's
	// subjectKeyIdentifier or, where an intermediate CVC signed this one,
	// its SubjectID.
	IssuerID [8]byte

	// SubjectID (5F20) is the card's Card UUID, the CHUID's GUID, in CICC;
	// in an intermediate CVC, the leftmost 8 bytes of the SHA-1 hash of its
	// public key's point, as [IntermediateSubjectID] makes it.
	SubjectID []byte

	// PublicKey (7F49) is the subject's: the card's secure messaging key, an
	// ECDH key on P-256 for cipher suite 2 or P-384 for 7.
	PublicKey *ecdh.PublicKey

	// Role (5F4C) is [CVCRoleCard] in CICC, [CVCRoleRoot] in an intermediate
	// CVC.
	Role byte

	// SignatureAlgorithm and Signature are the DigitalSignature (5F37): ECDSA
	// with SHA-256 or SHA-384 in CICC, its value an ECDSA-Sig-Value; RSA with
	// SHA-256 and PKCS #1 v1.5 padding in an intermediate CVC.
	SignatureAlgorithm asn1.ObjectIdentifier
	Signature          []byte

	// Raw is the CVC as it came, 7F21 and all: CICC's is what IDsICC hashes.
	Raw []byte

	signed []byte // the elements the signature is over, encoded
}

// The roles of a CVC, its 5F4C.
const (
	CVCRoleCard byte = 0x00 // the card's secure messaging CVC, CICC
	CVCRoleRoot byte = 0x12 // an intermediate CVC
)

// The elements of a CVC, tables 19 and 20, in the order they come.
const (
	tagCVC            tlv.Tag = 0x7F21
	tagCVCProfile     tlv.Tag = 0x5F29
	tagCVCIssuer      tlv.Tag = 0x42
	tagCVCSubject     tlv.Tag = 0x5F20
	tagCVCPublicKey   tlv.Tag = 0x7F49
	tagCVCAlgorithm   tlv.Tag = 0x06
	tagCVCPoint       tlv.Tag = 0x86
	tagCVCRole        tlv.Tag = 0x5F4C
	tagCVCSignature   tlv.Tag = 0x5F37
	cvcProfile                = 0x80 // the credential profile identifier
	cvcIssuerLength           = 8
	cardSubjectLength         = 16 // the Card UUID
	rootSubjectLength         = 8
)

var (
	oidECDSAWithSHA256  = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidECDSAWithSHA384  = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidSHA256WithRSA    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidCurveP256        = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	oidCurveP384        = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
	errCVCUnknownCurve  = errors.New("a curve other than P-256 and P-384")
	errCVCUnknownSigner = errors.New("a signature algorithm other than ECDSA with SHA-256 or SHA-384, or RSA with SHA-256")
)

// ErrCVC is a card verifiable certificate that is not as SP 800-73-5 part 2
// tables 19 and 20 lay it out, or whose signature does not verify.
var ErrCVC = errors.New("piv: not a card verifiable certificate of SP 800-73-5")

// digitalSignature is the DigitalSignature of tables 19 and 20.
type digitalSignature struct {
	Algorithm struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.RawValue `asn1:"optional"`
	}
	Value asn1.BitString
}

// ParseCVC reads a CVC, 7F21 and all, its elements in the order tables 19
// and 20 give them.
func ParseCVC(b []byte) (*CVC, error) {
	outer, rest, err := tlv.Decode(b)
	switch {
	case err != nil:
		return nil, fmt.Errorf("%w: %w", ErrCVC, err)
	case outer.Tag != tagCVC:
		return nil, fmt.Errorf("%w: a %v, not 7F21", ErrCVC, outer.Tag)
	case len(rest) > 0:
		return nil, fmt.Errorf("%w: %d bytes after it", ErrCVC, len(rest))
	}
	c := &CVC{Raw: bytes.Clone(b)}
	body := outer.Value
	next := func(want tlv.Tag) ([]byte, error) {
		t, after, err := tlv.Decode(body)
		if err != nil {
			return nil, err
		}
		if t.Tag != want {
			return nil, fmt.Errorf("a %v where %v comes", t.Tag, want)
		}
		body = after
		return t.Value, nil
	}
	if err := c.parse(next, func() { c.signed = bytes.Clone(outer.Value[:len(outer.Value)-len(body)]) }); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCVC, err)
	}
	if len(body) > 0 {
		return nil, fmt.Errorf("%w: %d bytes after its signature", ErrCVC, len(body))
	}
	return c, nil
}

func (c *CVC) parse(next func(tlv.Tag) ([]byte, error), signedEnd func()) error {
	profile, err := next(tagCVCProfile)
	if err != nil {
		return err
	}
	if !bytes.Equal(profile, []byte{cvcProfile}) {
		return fmt.Errorf("a credential profile identifier of %X, not 80", profile)
	}
	issuer, err := next(tagCVCIssuer)
	if err != nil {
		return err
	}
	if len(issuer) != cvcIssuerLength {
		return fmt.Errorf("an issuer identification number of %d bytes, not 8", len(issuer))
	}
	c.IssuerID = [8]byte(issuer)
	if c.SubjectID, err = next(tagCVCSubject); err != nil {
		return err
	}
	c.SubjectID = bytes.Clone(c.SubjectID)
	key, err := next(tagCVCPublicKey)
	if err != nil {
		return err
	}
	if c.PublicKey, err = parseCVCKey(key); err != nil {
		return err
	}
	role, err := next(tagCVCRole)
	if err != nil {
		return err
	}
	if len(role) != 1 {
		return fmt.Errorf("a role identifier of %d bytes", len(role))
	}
	c.Role = role[0]
	switch {
	case c.Role == CVCRoleCard && len(c.SubjectID) != cardSubjectLength:
		return fmt.Errorf("a subject identifier of %d bytes, not the Card UUID's 16", len(c.SubjectID))
	case c.Role == CVCRoleRoot && len(c.SubjectID) != rootSubjectLength:
		return fmt.Errorf("an intermediate CVC's subject identifier of %d bytes, not 8", len(c.SubjectID))
	case c.Role != CVCRoleCard && c.Role != CVCRoleRoot:
		return fmt.Errorf("a role identifier of %02X, not 00 or 12", c.Role)
	}
	signedEnd()
	sig, err := next(tagCVCSignature)
	if err != nil {
		return err
	}
	var ds digitalSignature
	if rest, err := asn1.Unmarshal(sig, &ds); err != nil || len(rest) > 0 {
		return errors.New("a DigitalSignature that is not one")
	}
	c.SignatureAlgorithm, c.Signature = ds.Algorithm.Algorithm, ds.Value.RightAlign()
	return c.checkAlgorithm(ds.Algorithm.Parameters)
}

// checkAlgorithm checks the signature's algorithm is the role's, with the
// parameters tables 19 and 20 give it: none for ECDSA, NULL for RSA.
func (c *CVC) checkAlgorithm(params asn1.RawValue) error {
	isECDSA := c.SignatureAlgorithm.Equal(oidECDSAWithSHA256) || c.SignatureAlgorithm.Equal(oidECDSAWithSHA384)
	switch {
	case c.Role == CVCRoleCard && !isECDSA:
		return fmt.Errorf("CICC signed with %v, not ECDSA", c.SignatureAlgorithm)
	case c.Role == CVCRoleCard && len(params.FullBytes) > 0:
		return errors.New("ECDSA with parameters, which it has none of")
	case c.Role == CVCRoleRoot && !c.SignatureAlgorithm.Equal(oidSHA256WithRSA):
		return fmt.Errorf("an intermediate CVC signed with %v, not RSA with SHA-256", c.SignatureAlgorithm)
	case c.Role == CVCRoleRoot && !bytes.Equal(params.FullBytes, asn1.NullBytes):
		return errors.New("RSA with SHA-256 whose parameters are not NULL")
	}
	return nil
}

func parseCVCKey(b []byte) (*ecdh.PublicKey, error) {
	oid, rest, err := tlv.Decode(b)
	if err != nil || oid.Tag != tagCVCAlgorithm {
		return nil, errors.New("a public key without its algorithm OID (06) first")
	}
	point, rest, err := tlv.Decode(rest)
	if err != nil || point.Tag != tagCVCPoint || len(rest) > 0 {
		return nil, errors.New("a public key without its point (86) alone after the OID")
	}
	curve, err := curveOf(oid.Value)
	if err != nil {
		return nil, err
	}
	pub, err := curve.NewPublicKey(point.Value) // partial public-key validation
	if err != nil {
		return nil, fmt.Errorf("the public key: %w", err)
	}
	return pub, nil
}

// curveOf is the curve of a CVC's algorithm OID, its contents encoded.
func curveOf(oid []byte) (ecdh.Curve, error) {
	var id asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(append([]byte{0x06, byte(len(oid))}, oid...), &id); err != nil { //nolint:gosec // a TLV's value: short
		return nil, err
	}
	switch {
	case id.Equal(oidCurveP256):
		return ecdh.P256(), nil
	case id.Equal(oidCurveP384):
		return ecdh.P384(), nil
	}
	return nil, fmt.Errorf("%w: %v", errCVCUnknownCurve, id)
}

func curveOID(c ecdh.Curve) (asn1.ObjectIdentifier, error) {
	switch c {
	case ecdh.P256():
		return oidCurveP256, nil
	case ecdh.P384():
		return oidCurveP384, nil
	}
	return nil, errCVCUnknownCurve
}

// Suite is the secure messaging cipher suite of the CVC's key:
// [CipherSuite2] for a key on P-256, [CipherSuite7] for one on P-384.
func (c *CVC) Suite() Algorithm {
	if c.PublicKey.Curve() == ecdh.P384() {
		return CipherSuite7
	}
	return CipherSuite2
}

// CheckSignatureFrom checks the CVC's signature with pub: the content signing
// certificate's key, an *ecdsa.PublicKey or *rsa.PublicKey, or the
// intermediate CVC's, an *ecdh.PublicKey.
func (c *CVC) CheckSignatureFrom(pub crypto.PublicKey) error {
	if k, ok := pub.(*ecdh.PublicKey); ok {
		var err error
		if pub, err = ecdsaKey(k); err != nil {
			return fmt.Errorf("%w: %w", ErrCVC, err)
		}
	}
	h, err := c.hash()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCVC, err)
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if c.SignatureAlgorithm.Equal(oidSHA256WithRSA) || !ecdsa.VerifyASN1(k, h, c.Signature) {
			return fmt.Errorf("%w: its signature does not verify", ErrCVC)
		}
	case *rsa.PublicKey:
		if !c.SignatureAlgorithm.Equal(oidSHA256WithRSA) || rsa.VerifyPKCS1v15(k, crypto.SHA256, h, c.Signature) != nil {
			return fmt.Errorf("%w: its signature does not verify", ErrCVC)
		}
	default:
		return fmt.Errorf("%w: a key of %T", ErrCVC, pub)
	}
	return nil
}

func (c *CVC) hash() ([]byte, error) {
	switch {
	case c.SignatureAlgorithm.Equal(oidECDSAWithSHA384):
		h := sha512.Sum384(c.signed)
		return h[:], nil
	case c.SignatureAlgorithm.Equal(oidECDSAWithSHA256), c.SignatureAlgorithm.Equal(oidSHA256WithRSA):
		h := sha256.Sum256(c.signed)
		return h[:], nil
	}
	return nil, errCVCUnknownSigner
}

func ecdsaKey(k *ecdh.PublicKey) (*ecdsa.PublicKey, error) {
	switch k.Curve() {
	case ecdh.P256():
		return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), k.Bytes())
	case ecdh.P384():
		return ecdsa.ParseUncompressedPublicKey(elliptic.P384(), k.Bytes())
	}
	return nil, errCVCUnknownCurve
}

// IntermediateSubjectID is an intermediate CVC's subject identifier for pub,
// part 2 table 20: the leftmost 8 bytes of the SHA-1 hash of its point.
func IntermediateSubjectID(pub *ecdh.PublicKey) []byte {
	h := sha1.Sum(pub.Bytes()) //nolint:gosec // table 20's
	return h[:rootSubjectLength]
}

// IssuerID is the issuer identification number a CVC that cert's key signs
// carries: the leftmost 8 bytes of its subjectKeyIdentifier.
func IssuerID(subjectKeyID []byte) ([8]byte, error) {
	if len(subjectKeyID) < cvcIssuerLength {
		return [8]byte{}, fmt.Errorf("%w: a subjectKeyIdentifier of %d bytes, not 8 or more", ErrCVC, len(subjectKeyID))
	}
	return [8]byte(subjectKeyID), nil
}

// NewCVC is template, its IssuerID, SubjectID, PublicKey and Role set,
// signed by signer: ECDSA, with SHA-256 for a key on P-256 and SHA-384 for
// one on P-384, for CICC; RSA with SHA-256 for an intermediate CVC. Before it
// signs CICC the issuer has the card prove it holds the private key, as part
// 2 §4.1.5 has it.
func NewCVC(template *CVC, signer crypto.Signer) (*CVC, error) {
	c := *template
	var h crypto.Hash
	var opts crypto.SignerOpts
	switch k := signer.Public().(type) {
	case *ecdsa.PublicKey:
		if c.Role != CVCRoleCard {
			return nil, fmt.Errorf("%w: an intermediate CVC is signed with RSA", ErrCVC)
		}
		h, c.SignatureAlgorithm = crypto.SHA256, oidECDSAWithSHA256
		if k.Curve.Params().BitSize == 384 {
			h, c.SignatureAlgorithm = crypto.SHA384, oidECDSAWithSHA384
		}
		opts = h
	case *rsa.PublicKey:
		if c.Role != CVCRoleRoot {
			return nil, fmt.Errorf("%w: CICC is signed with ECDSA", ErrCVC)
		}
		h, c.SignatureAlgorithm = crypto.SHA256, oidSHA256WithRSA
		opts = h
	default:
		return nil, fmt.Errorf("%w: a signer of %T", ErrCVC, k)
	}
	signed, err := c.appendSigned(nil)
	if err != nil {
		return nil, err
	}
	d := h.New()
	d.Write(signed)
	if c.Signature, err = signer.Sign(rand.Reader, d.Sum(nil), opts); err != nil {
		return nil, err
	}
	var ds digitalSignature
	ds.Algorithm.Algorithm = c.SignatureAlgorithm
	if c.Role == CVCRoleRoot {
		ds.Algorithm.Parameters = asn1.NullRawValue
	}
	ds.Value = asn1.BitString{Bytes: c.Signature, BitLength: 8 * len(c.Signature)}
	sig, err := asn1.Marshal(ds)
	if err != nil {
		return nil, err
	}
	body := tlv.Append(signed, tagCVCSignature, sig)
	return ParseCVC(tlv.Append(nil, tagCVC, body))
}

// appendSigned appends the elements the signature is over.
func (c *CVC) appendSigned(b []byte) ([]byte, error) {
	if c.PublicKey == nil {
		return nil, fmt.Errorf("%w: no public key", ErrCVC)
	}
	oid, err := curveOID(c.PublicKey.Curve())
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCVC, err)
	}
	der, err := asn1.Marshal(oid)
	if err != nil {
		return nil, err
	}
	b = tlv.Append(b, tagCVCProfile, []byte{cvcProfile})
	b = tlv.Append(b, tagCVCIssuer, c.IssuerID[:])
	b = tlv.Append(b, tagCVCSubject, c.SubjectID)
	b = tlv.AppendConstructed(b, tagCVCPublicKey, func(b []byte) []byte {
		b = tlv.Append(b, tagCVCAlgorithm, der[2:])
		return tlv.Append(b, tagCVCPoint, c.PublicKey.Bytes())
	})
	return tlv.Append(b, tagCVCRole, []byte{c.Role}), nil
}

// MarshalBinary is the CVC as it came, or was signed: Raw.
func (c *CVC) MarshalBinary() ([]byte, error) {
	if len(c.Raw) == 0 {
		return nil, fmt.Errorf("%w: not signed", ErrCVC)
	}
	return bytes.Clone(c.Raw), nil
}

// cardID is IDsICC, step H6: the leftmost 8 bytes of SHA-256 of CICC.
func (c *CVC) cardID() [8]byte {
	h := sha256.Sum256(c.Raw)
	return [8]byte(h[:8])
}
