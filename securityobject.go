package piv

import (
	"cmp"
	"context"
	"crypto"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"maps"
	"slices"

	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/iso7816/tlv"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"

	"github.com/smartcard-go/piv/internal/wire"
)

// DataGroup maps a data group of the LDS Security Object to the PIV data
// object it hashes, by its container ID, SP 800-73-5 part 1 §3.1.7.
type DataGroup struct {
	Number    byte
	Container uint16
}

// SecurityObject is the Security Object, SP 800-73-5 part 1 table 13: which
// objects the LDS Security Object hashes, and that signed object.
type SecurityObject struct {
	Mapping    []DataGroup
	SignedData []byte // BB: a CMS SignedData of ICAO 9303 part 10's LDS Security Object
}

// Tag is the Security Object's.
func (SecurityObject) Tag() Tag { return ObjectSecurityObject }

// MarshalBinary writes the elements of table 13.
func (s SecurityObject) MarshalBinary() ([]byte, error) {
	mapping := make([]byte, 0, 3*len(s.Mapping))
	for _, g := range s.Mapping {
		mapping = binary.BigEndian.AppendUint16(append(mapping, g.Number), g.Container)
	}
	if err := limit("the mapping (BA)", mapping, 30); err != nil {
		return nil, err
	}
	return marshalTLV(wire.SecurityObject{Mapping: mapping, SignedData: s.SignedData, ErrorDetection: empty})
}

// UnmarshalBinary reads the elements of table 13.
func (s *SecurityObject) UnmarshalBinary(value []byte) error {
	var w wire.SecurityObject
	if err := tlv.Unmarshal(value, &w); err != nil {
		return errorf("%w", err)
	}
	if len(w.Mapping)%3 != 0 {
		return errorf("a mapping of %d bytes, not three for each object", len(w.Mapping))
	}
	*s = SecurityObject{SignedData: clone(w.SignedData)}
	for g := range len(w.Mapping) / 3 {
		b := w.Mapping[3*g:]
		s.Mapping = append(s.Mapping, DataGroup{Number: b[0], Container: binary.BigEndian.Uint16(b[1:3])})
	}
	return nil
}

// OIDLDSSecurityObject is the eContentType of the Security Object's
// signature: ICAO 9303 part 10's id-icao-mrtd-security-ldsSecurityObject.
// NewSecurityObject writes it.
var OIDLDSSecurityObject = asn1.ObjectIdentifier{2, 23, 136, 1, 1, 1}

// OIDLDSSecurityObjectArc1327 is the same content type under the arc
// 1.3.27, which issuers write as well: it is read as OIDLDSSecurityObject is.
var OIDLDSSecurityObjectArc1327 = asn1.ObjectIdentifier{1, 3, 27, 1, 1, 1}

// ldsContent reports whether t is an LDS Security Object's content type.
func ldsContent(t asn1.ObjectIdentifier) bool {
	return t.Equal(OIDLDSSecurityObject) || t.Equal(OIDLDSSecurityObjectArc1327)
}

type dataGroupHash struct {
	Number int
	Hash   []byte
}

// The digest algorithms a Security Object may name, SP 800-78-5.
var securityHashes = map[crypto.Hash]asn1.ObjectIdentifier{
	crypto.SHA256: {2, 16, 840, 1, 101, 3, 4, 2, 1},
	crypto.SHA384: {2, 16, 840, 1, 101, 3, 4, 2, 2},
	crypto.SHA512: {2, 16, 840, 1, 101, 3, 4, 2, 3},
}

// containers are the container IDs of SP 800-73-5 part 1 table 2, by the
// tag the card names each object by.
var containers = func() map[uint16]Tag {
	m := map[uint16]Tag{
		0xDB00: ObjectCapability,
		0x3000: ObjectCHUID,
		0x0101: 0x5FC105, // X.509 Certificate for PIV Authentication
		0x6010: ObjectFingerprints,
		0x9000: ObjectSecurityObject,
		0x6030: ObjectFacialImage,
		0x0500: 0x5FC101, // X.509 Certificate for Card Authentication
		0x0100: 0x5FC10A, // X.509 Certificate for Digital Signature
		0x0102: 0x5FC10B, // X.509 Certificate for Key Management
		0x3001: ObjectPrintedInformation,
		0x6050: ObjectDiscovery,
		0x6060: ObjectKeyHistory,
		0x1015: ObjectIrisImages,
		0x1016: ObjectBiometricGroup,
		0x1017: ObjectSecureMessagingSigner,
		0x1018: ObjectPairingCode,
	}
	for n := range lastRetired - firstRetired + 1 {
		m[0x1001+uint16(n)] = 0x5FC10D + Tag(n) // the retired key management certificates
	}
	return m
}()

// containerOf is the container ID of the object tagged t.
func containerOf(t Tag) (uint16, bool) {
	for id, tag := range containers {
		if tag == t {
			return id, true
		}
	}
	return 0, false
}

// ObjectHash is the hash the Security Object holds of a data object.
type ObjectHash struct {
	Object Tag
	Hash   []byte
}

// Contents reads the LDS Security Object the Security Object signs: its hash
// algorithm, and the hash of each object it maps. It does not check the
// signature: [SecurityObject.VerifySignature] does, and returns the same.
func (s SecurityObject) Contents() (crypto.Hash, []ObjectHash, error) {
	sd, err := cms.Parse(s.SignedData)
	if err != nil {
		return 0, nil, errorf("the Security Object: %w", err)
	}
	if !ldsContent(sd.ContentType) || sd.Content == nil {
		return 0, nil, errorf("the Security Object: content of type %v, not an LDS Security Object", sd.ContentType)
	}
	return s.hashes(sd.Content)
}

// hashes reads the LDS Security Object content, and maps its hashes to objects.
func (s SecurityObject) hashes(content []byte) (crypto.Hash, []ObjectHash, error) {
	algOID, dgHashes, err := parseLDSSecurityObject(content)
	if err != nil {
		return 0, nil, errorf("%w: the LDS Security Object: %w", ErrSignature, err)
	}
	var h crypto.Hash
	for hash, oid := range securityHashes {
		if oid.Equal(algOID) {
			h = hash
		}
	}
	if h == 0 {
		return 0, nil, errorf("%w: a hash algorithm %v SP 800-78-5 does not list", ErrSignature, algOID)
	}
	if len(dgHashes) == 0 {
		return 0, nil, errorf("%w: the LDS Security Object holds no data group hashes", ErrSignature)
	}
	if len(s.Mapping) != len(dgHashes) {
		return 0, nil, errorf("%w: the Security Object maps %d data groups, but the signed LDS Security Object holds %d", ErrSignature, len(s.Mapping), len(dgHashes))
	}
	seenDG := make(map[byte]bool, len(s.Mapping))
	seenContainer := make(map[uint16]bool, len(s.Mapping))
	hashes := make([]ObjectHash, 0, len(s.Mapping))
	for _, g := range s.Mapping {
		if seenDG[g.Number] {
			return 0, nil, errorf("%w: data group %d mapped more than once", ErrSignature, g.Number)
		}
		if seenContainer[g.Container] {
			return 0, nil, errorf("%w: container %04X mapped more than once", ErrSignature, g.Container)
		}
		seenDG[g.Number] = true
		seenContainer[g.Container] = true
		object, ok := containers[g.Container]
		if !ok {
			return 0, nil, errorf("%w: data group %d maps container %04X, which SP 800-73-5 does not have", ErrSignature, g.Number, g.Container)
		}
		i := slices.IndexFunc(dgHashes, func(d dataGroupHash) bool { return d.Number == int(g.Number) })
		if i < 0 {
			return 0, nil, errorf("%w: data group %d has no hash", ErrSignature, g.Number)
		}
		if len(dgHashes[i].Hash) != h.Size() {
			return 0, nil, errorf("%w: data group %d hash is %d bytes, not %d", ErrSignature, g.Number, len(dgHashes[i].Hash), h.Size())
		}
		hashes = append(hashes, ObjectHash{Object: object, Hash: dgHashes[i].Hash})
	}
	return h, hashes, nil
}

// parseLDSSecurityObject strictly decodes an ICAO 9303 part 10 §4.6.2.3
// LDSSecurityObject DER structure.
func parseLDSSecurityObject(content []byte) (asn1.ObjectIdentifier, []dataGroupHash, error) {
	in := cryptobyte.String(content)
	var outer, algSeq, dgSeq cryptobyte.String
	var version int
	if !in.ReadASN1(&outer, cbasn1.SEQUENCE) || !in.Empty() {
		return nil, nil, errors.New("malformed DER sequence")
	}
	if !outer.ReadASN1Integer(&version) || version < 0 {
		return nil, nil, errors.New("invalid version")
	}
	var algOID asn1.ObjectIdentifier
	if !outer.ReadASN1(&algSeq, cbasn1.SEQUENCE) || !algSeq.ReadASN1ObjectIdentifier(&algOID) {
		return nil, nil, errors.New("invalid hashAlgorithm")
	}
	if !algSeq.Empty() {
		var nullVal cryptobyte.String
		if !algSeq.ReadASN1(&nullVal, cbasn1.NULL) || !nullVal.Empty() || !algSeq.Empty() {
			return nil, nil, errors.New("invalid hashAlgorithm parameters")
		}
	}
	if !outer.ReadASN1(&dgSeq, cbasn1.SEQUENCE) || !outer.Empty() {
		return nil, nil, errors.New("invalid dataGroupHashValues")
	}
	var out []dataGroupHash
	seen := make(map[int]bool)
	for !dgSeq.Empty() {
		var item, hashBytes cryptobyte.String
		var num int
		if !dgSeq.ReadASN1(&item, cbasn1.SEQUENCE) ||
			!item.ReadASN1Integer(&num) ||
			num < 0 || num > 255 ||
			!item.ReadASN1(&hashBytes, cbasn1.OCTET_STRING) ||
			!item.Empty() {
			return nil, nil, errors.New("invalid dataGroupHash entry")
		}
		if seen[num] {
			return nil, nil, errors.New("duplicate dataGroupHash number")
		}
		seen[num] = true
		out = append(out, dataGroupHash{Number: num, Hash: []byte(hashBytes)})
	}
	return algOID, out, nil
}

// ContainerObject is the object of a container ID of SP 800-73-5 part 1
// table 2, such as 3000, the CHUID.
func ContainerObject(id uint16) (Tag, bool) {
	t, ok := containers[id]
	return t, ok
}

// VerifySignature checks the Security Object's signature, SP 800-73-5 part 1
// §3.1.7: an LDS Security Object of ICAO 9303 part 10, signed with the CHUID's
// content signing key by signer, the certificate [CHUID.VerifySignature]
// returns. It returns the hash algorithm and the hash of each object it maps.
func (s SecurityObject) VerifySignature(signer *x509.Certificate) (crypto.Hash, []ObjectHash, error) {
	sd, err := cms.Parse(s.SignedData)
	if err != nil {
		return 0, nil, errorf("%w: %w", ErrSignature, err)
	}
	if !ldsContent(sd.ContentType) || sd.Content == nil {
		return 0, nil, errorf("%w: content of type %v, not an LDS Security Object", ErrSignature, sd.ContentType)
	}
	if len(sd.Signers) != 1 {
		return 0, nil, errorf("%w: %d signers, not one", ErrSignature, len(sd.Signers))
	}
	signers, err := sd.Verify(cms.VerifyOptions{Certificates: []*x509.Certificate{signer}})
	if err != nil {
		return 0, nil, errorf("%w: %w", ErrSignature, err)
	}
	if !signers[0].Equal(signer) {
		return 0, nil, errorf("%w: signed by %v, not the CHUID's signer", ErrSignature, signers[0].Subject)
	}

	return s.hashes(sd.Content)
}

// VerifySecurityObject checks the card's signed objects against one another,
// as SP 800-73-5 part 1 §3.1.7 and FIPS 201-3 have the Security Object guard
// them from being spliced from other cards: the CHUID's signature, by a
// content signing certificate valid under opts; the Security Object's, by the
// same key; and the hash of each object the Security Object maps. It returns
// the objects whose hashes it checked.
//
// The objects the PIN guards, such as the Printed Information, are read too:
// verify the PIN first. Whether an object's hash is of its value or of the
// value in its 53, the standards leave open, so either is taken.
func (c *Card) VerifySecurityObject(ctx context.Context, opts x509.VerifyOptions) ([]Tag, error) {
	chuid, err := c.CHUID(ctx)
	if err != nil {
		return nil, err
	}
	signer, _, err := chuid.VerifySignature(opts)
	if err != nil {
		return nil, errorf("the CHUID: %w", err)
	}
	so, err := c.Get[SecurityObject](ctx)
	if err != nil {
		return nil, err
	}
	h, hashes, err := so.VerifySignature(signer)
	if err != nil {
		return nil, errorf("the Security Object: %w", err)
	}
	return c.VerifyObjectHashes(ctx, h, hashes)
}

// VerifyObjectHashes reads each object in hashes from the card and verifies its
// digest under h, as returned by [SecurityObject.VerifySignature]. Whether an
// object's hash is of its raw value or of the value wrapped in its GET DATA
// tag (53, 7E, or 7F61), either is accepted. It returns the objects checked
// before any failure.
func (c *Card) VerifyObjectHashes(ctx context.Context, h crypto.Hash, hashes []ObjectHash) ([]Tag, error) {
	if h == 0 || !h.Available() {
		return nil, errorf("%w: hash algorithm %v is not available", ErrSignature, h)
	}
	checked := make([]Tag, 0, len(hashes))
	for _, oh := range hashes {
		value, err := c.Object(ctx, oh.Object)
		if err != nil {
			return checked, errorf("object %v, which the Security Object hashes: %w", oh.Object, err)
		}
		if !hashedAs(h, oh.Hash, value, tlv.Append(nil, wrapper(oh.Object), value)) {
			return checked, errorf("%w: object %v is not what the Security Object hashed", ErrSignature, oh.Object)
		}
		checked = append(checked, oh.Object)
	}
	return checked, nil
}

// hashedAs reports whether want is h's hash of one of encodings.
func hashedAs(h crypto.Hash, want []byte, encodings ...[]byte) bool {
	for _, e := range encodings {
		hh := h.New()
		hh.Write(e)
		if subtle.ConstantTimeCompare(hh.Sum(nil), want) == 1 {
			return true
		}
	}
	return false
}

// NewSecurityObject makes a Security Object of the objects, by tag and value,
// as SP 800-73-5 part 1 §3.1.7 has it: a data group for each, in the order of
// their container IDs, hashed with h, the LDS Security Object signed by key,
// the CHUID's content signing key, whose certificate cert is left out, being
// in the CHUID.
func NewSecurityObject(objects map[Tag][]byte, cert *x509.Certificate, key crypto.Signer, h crypto.Hash) (*SecurityObject, error) {
	oid, ok := securityHashes[h]
	if !ok {
		return nil, errorf("a Security Object hashed with %v, which SP 800-78-5 does not list", h)
	}
	type entry struct {
		container uint16
		tag       Tag
	}
	var entries []entry
	for _, t := range slices.Sorted(maps.Keys(objects)) {
		id, ok := containerOf(t)
		if !ok {
			return nil, errorf("object %v has no container ID", t)
		}
		entries = append(entries, entry{id, t})
	}
	slices.SortFunc(entries, func(a, b entry) int { return cmp.Compare(a.container, b.container) })

	so := &SecurityObject{}
	var dgHashes []dataGroupHash
	for i, e := range entries {
		n := i + 1
		hh := h.New()
		hh.Write(objects[e.tag])
		so.Mapping = append(so.Mapping, DataGroup{Number: byte(n), Container: e.container})
		dgHashes = append(dgHashes, dataGroupHash{Number: n, Hash: hh.Sum(nil)})
	}
	content, err := marshalLDSSecurityObject(oid, dgHashes)
	if err != nil {
		return nil, errorf("encode the Security Object: %w", err)
	}
	so.SignedData, err = cms.Sign(content, cert, key, cms.SignOptions{
		ContentType:      OIDLDSSecurityObject,
		Hash:             h,
		OmitCertificates: true,
	})
	if err != nil {
		return nil, errorf("sign the Security Object: %w", err)
	}
	return so, nil
}

func marshalLDSSecurityObject(hashOID asn1.ObjectIdentifier, groups []dataGroupHash) ([]byte, error) {
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1Int64(0)
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(hashOID)
		})
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			for _, g := range groups {
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1Int64(int64(g.Number))
					b.AddASN1OctetString(g.Hash)
				})
			}
		})
	})
	return b.Bytes()
}
