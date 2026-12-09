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

	"github.com/smartcard-go/iso7816/tlv"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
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
	tagCVC            Tag = 0x7F21
	tagCVCProfile     Tag = 0x5F29
	tagCVCIssuer      Tag = 0x42
	tagCVCSubject     Tag = 0x5F20
	tagCVCPublicKey   Tag = 0x7F49
	tagCVCAlgorithm   Tag = 0x06
	tagCVCPoint       Tag = 0x86
	tagCVCRole        Tag = 0x5F4C
	tagCVCSignature   Tag = 0x5F37
	cvcProfile            = 0x80 // the credential profile identifier
	cvcIssuerLength       = 8
	cardSubjectLength     = 16 // the Card UUID
	rootSubjectLength     = 8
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
var ErrCVC = errors.New("not a card verifiable certificate of SP 800-73-5")

// ParseCVC reads a CVC, 7F21 and all, its elements in the order tables 19
// and 20 give them.
func ParseCVC(b []byte) (*CVC, error) {
	outer, rest, err := tlv.Decode(b)
	switch {
	case err != nil:
		return nil, errorf("%w: %w", ErrCVC, err)
	case outer.Tag != tagCVC:
		return nil, errorf("%w: a %v, not 7F21", ErrCVC, outer.Tag)
	case len(rest) > 0:
		return nil, errorf("%w: %d bytes after it", ErrCVC, len(rest))
	}
	c := &CVC{Raw: bytes.Clone(b)}
	e := &cvcElements{all: outer.Value, rest: outer.Value}
	if err := c.parse(e); err != nil {
		return nil, errorf("%w: %w", ErrCVC, err)
	}
	if len(e.rest) > 0 {
		return nil, errorf("%w: %d bytes after its signature", ErrCVC, len(e.rest))
	}
	return c, nil
}

// cvcElements are a CVC's elements, read one after another.
type cvcElements struct{ all, rest []byte }

// next reads the next element, whose tag is want.
func (e *cvcElements) next(want Tag) ([]byte, error) {
	t, rest, err := tlv.Decode(e.rest)
	if err != nil {
		return nil, err
	}
	if t.Tag != want {
		return nil, errorf("a %v where %v comes", t.Tag, want)
	}
	e.rest = rest
	return t.Value, nil
}

// read is the elements next has read.
func (e *cvcElements) read() []byte { return e.all[:len(e.all)-len(e.rest)] }

// parse reads c's elements from e: those the signature is over, then the
// signature.
func (c *CVC) parse(e *cvcElements) error {
	profile, err := e.next(tagCVCProfile)
	if err != nil {
		return err
	}
	if !bytes.Equal(profile, []byte{cvcProfile}) {
		return errorf("a credential profile identifier of %X, not 80", profile)
	}
	issuer, err := e.next(tagCVCIssuer)
	if err != nil {
		return err
	}
	if len(issuer) != cvcIssuerLength {
		return errorf("an issuer identification number of %d bytes, not 8", len(issuer))
	}
	c.IssuerID = [8]byte(issuer)
	if c.SubjectID, err = e.next(tagCVCSubject); err != nil {
		return err
	}
	c.SubjectID = bytes.Clone(c.SubjectID)
	key, err := e.next(tagCVCPublicKey)
	if err != nil {
		return err
	}
	if c.PublicKey, err = parseCVCKey(key); err != nil {
		return err
	}
	role, err := e.next(tagCVCRole)
	if err != nil {
		return err
	}
	if len(role) != 1 {
		return errorf("a role identifier of %d bytes", len(role))
	}
	c.Role = role[0]
	switch {
	case c.Role == CVCRoleCard && len(c.SubjectID) != cardSubjectLength:
		return errorf("a subject identifier of %d bytes, not the Card UUID's 16", len(c.SubjectID))
	case c.Role == CVCRoleRoot && len(c.SubjectID) != rootSubjectLength:
		return errorf("an intermediate CVC's subject identifier of %d bytes, not 8", len(c.SubjectID))
	case c.Role != CVCRoleCard && c.Role != CVCRoleRoot:
		return errorf("a role identifier of %02X, not 00 or 12", c.Role)
	}
	c.signed = bytes.Clone(e.read())
	sig, err := e.next(tagCVCSignature)
	if err != nil {
		return err
	}
	alg, hasNull, hasExtra, value, err := parseCVCDigitalSignature(sig)
	if err != nil {
		return err
	}
	c.SignatureAlgorithm, c.Signature = alg, value
	return c.checkAlgorithm(hasNull, hasExtra)
}

func parseCVCDigitalSignature(sig []byte) (alg asn1.ObjectIdentifier, hasNull, hasExtra bool, value []byte, err error) {
	in := cryptobyte.String(sig)
	var outer, algSeq cryptobyte.String
	var bits asn1.BitString
	if !in.ReadASN1(&outer, cbasn1.SEQUENCE) || !in.Empty() {
		return nil, false, false, nil, errors.New("a DigitalSignature that is not one")
	}
	if !outer.ReadASN1(&algSeq, cbasn1.SEQUENCE) || !algSeq.ReadASN1ObjectIdentifier(&alg) {
		return nil, false, false, nil, errors.New("a DigitalSignature that is not one")
	}
	if !algSeq.Empty() {
		var nullVal cryptobyte.String
		if algSeq.ReadASN1(&nullVal, cbasn1.NULL) && nullVal.Empty() && algSeq.Empty() {
			hasNull = true
		} else {
			hasExtra = true
		}
	}
	if !outer.ReadASN1BitString(&bits) || !outer.Empty() || bits.BitLength%8 != 0 {
		return nil, false, false, nil, errors.New("a DigitalSignature that is not one")
	}
	return alg, hasNull, hasExtra, bits.RightAlign(), nil
}

// checkAlgorithm checks the signature's algorithm is the role's, with the
// parameters tables 19 and 20 give it: none for ECDSA, NULL for RSA.
func (c *CVC) checkAlgorithm(hasNull, hasExtra bool) error {
	isECDSA := c.SignatureAlgorithm.Equal(oidECDSAWithSHA256) || c.SignatureAlgorithm.Equal(oidECDSAWithSHA384)
	switch {
	case c.Role == CVCRoleCard && !isECDSA:
		return errorf("CICC signed with %v, not ECDSA", c.SignatureAlgorithm)
	case c.Role == CVCRoleCard && (hasNull || hasExtra):
		return errors.New("ECDSA with parameters, which it has none of")
	case c.Role == CVCRoleRoot && !c.SignatureAlgorithm.Equal(oidSHA256WithRSA):
		return errorf("an intermediate CVC signed with %v, not RSA with SHA-256", c.SignatureAlgorithm)
	case c.Role == CVCRoleRoot && (!hasNull || hasExtra):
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
		return nil, errorf("the public key: %w", err)
	}
	return pub, nil
}

// curveOf is the curve of a CVC's algorithm OID, its contents encoded.
func curveOf(oid []byte) (ecdh.Curve, error) {
	s := cryptobyte.String(tlv.Append(nil, tagCVCAlgorithm, oid))
	var id asn1.ObjectIdentifier
	if !s.ReadASN1ObjectIdentifier(&id) || !s.Empty() {
		return nil, errors.New("an invalid curve OID")
	}
	switch {
	case id.Equal(oidCurveP256):
		return ecdh.P256(), nil
	case id.Equal(oidCurveP384):
		return ecdh.P384(), nil
	}
	return nil, errorf("%w: %v", errCVCUnknownCurve, id)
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
// [CipherSuite2] for a key on P-256, [CipherSuite7] for one on P-384, or 0
// where the CVC has no public key.
func (c *CVC) Suite() Algorithm {
	if c == nil || c.PublicKey == nil {
		return 0
	}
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
		if k == nil {
			return errorf("%w: nil public key", ErrCVC)
		}
		var err error
		if pub, err = ecdsaKey(k); err != nil {
			return errorf("%w: %w", ErrCVC, err)
		}
	}
	h, err := c.hash()
	if err != nil {
		return errorf("%w: %w", ErrCVC, err)
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k == nil || c.SignatureAlgorithm.Equal(oidSHA256WithRSA) || !ecdsa.VerifyASN1(k, h, c.Signature) {
			return errorf("%w: its signature does not verify", ErrCVC)
		}
	case *rsa.PublicKey:
		if k == nil || !c.SignatureAlgorithm.Equal(oidSHA256WithRSA) || rsa.VerifyPKCS1v15(k, crypto.SHA256, h, c.Signature) != nil {
			return errorf("%w: its signature does not verify", ErrCVC)
		}
	default:
		return errorf("%w: a key of %T", ErrCVC, pub)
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
// part 2 table 20: the leftmost 8 bytes of the SHA-1 hash of its point, or
// nil if pub is nil.
func IntermediateSubjectID(pub *ecdh.PublicKey) []byte {
	if pub == nil {
		return nil
	}
	h := sha1.Sum(pub.Bytes()) //nolint:gosec // table 20's
	return h[:rootSubjectLength]
}

// IssuerID is the issuer identification number a CVC carries where the key
// of the certificate whose subjectKeyIdentifier is subjectKeyID signed it:
// the identifier's leftmost 8 bytes.
func IssuerID(subjectKeyID []byte) ([8]byte, error) {
	if len(subjectKeyID) < cvcIssuerLength {
		return [8]byte{}, errorf("%w: a subjectKeyIdentifier of %d bytes, not 8 or more", ErrCVC, len(subjectKeyID))
	}
	return [8]byte(subjectKeyID), nil
}

// NewCVC is template, its IssuerID, SubjectID, PublicKey and Role set,
// signed by signer: ECDSA, with SHA-256 for a key on P-256 and SHA-384 for
// one on P-384, for CICC; RSA with SHA-256 for an intermediate CVC. Before it
// signs CICC the issuer has the card prove it holds the private key, as part
// 2 §4.1.5 has it.
func NewCVC(template *CVC, signer crypto.Signer) (*CVC, error) {
	if template == nil {
		return nil, errorf("%w: nil template", ErrCVC)
	}
	if signer == nil {
		return nil, errorf("%w: nil signer", ErrCVC)
	}
	c := *template
	var h crypto.Hash
	var opts crypto.SignerOpts
	switch k := signer.Public().(type) {
	case *ecdsa.PublicKey:
		if c.Role != CVCRoleCard {
			return nil, errorf("%w: an intermediate CVC is signed with RSA", ErrCVC)
		}
		h, c.SignatureAlgorithm = crypto.SHA256, oidECDSAWithSHA256
		if k.Curve.Params().BitSize == 384 {
			h, c.SignatureAlgorithm = crypto.SHA384, oidECDSAWithSHA384
		}
		opts = h
	case *rsa.PublicKey:
		if c.Role != CVCRoleRoot {
			return nil, errorf("%w: CICC is signed with ECDSA", ErrCVC)
		}
		h, c.SignatureAlgorithm = crypto.SHA256, oidSHA256WithRSA
		opts = h
	default:
		return nil, errorf("%w: a signer of %T", ErrCVC, k)
	}
	signed, err := c.appendSigned(nil)
	if err != nil {
		return nil, err
	}
	d := h.New()
	d.Write(signed)
	if c.Signature, err = signer.Sign(rand.Reader, d.Sum(nil), opts); err != nil {
		return nil, errorf("%w: %w", ErrCVC, err)
	}
	sig, err := marshalCVCDigitalSignature(c.SignatureAlgorithm, c.Role == CVCRoleRoot, c.Signature)
	if err != nil {
		return nil, errorf("%w: %w", ErrCVC, err)
	}
	body := tlv.Append(signed, tagCVCSignature, sig)
	return ParseCVC(tlv.Append(nil, tagCVC, body))
}

func marshalCVCDigitalSignature(alg asn1.ObjectIdentifier, withNull bool, sig []byte) ([]byte, error) {
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(alg)
			if withNull {
				b.AddASN1NULL()
			}
		})
		b.AddASN1BitString(sig)
	})
	return b.Bytes()
}

// appendSigned appends the elements the signature is over.
func (c *CVC) appendSigned(b []byte) ([]byte, error) {
	if c.PublicKey == nil {
		return nil, errorf("%w: no public key", ErrCVC)
	}
	oid, err := curveOID(c.PublicKey.Curve())
	if err != nil {
		return nil, errorf("%w: %w", ErrCVC, err)
	}
	var oidBuf cryptobyte.Builder
	oidBuf.AddASN1ObjectIdentifier(oid)
	derOID, err := oidBuf.Bytes()
	if err != nil {
		return nil, errorf("%w: %w", ErrCVC, err)
	}
	b = tlv.Append(b, tagCVCProfile, []byte{cvcProfile})
	b = tlv.Append(b, tagCVCIssuer, c.IssuerID[:])
	b = tlv.Append(b, tagCVCSubject, c.SubjectID)
	b = tlv.AppendConstructed(b, tagCVCPublicKey, func(b []byte) []byte {
		b = append(b, derOID...)
		return tlv.Append(b, tagCVCPoint, c.PublicKey.Bytes())
	})
	return tlv.Append(b, tagCVCRole, []byte{c.Role}), nil
}

// MarshalBinary is the CVC as it came, or was signed: Raw.
func (c *CVC) MarshalBinary() ([]byte, error) {
	if len(c.Raw) == 0 {
		return nil, errorf("%w: not signed", ErrCVC)
	}
	return bytes.Clone(c.Raw), nil
}

// cardID is IDsICC, step H6: the leftmost 8 bytes of SHA-256 of CICC.
func (c *CVC) cardID() [8]byte {
	h := sha256.Sum256(c.Raw)
	return [8]byte(h[:8])
}
