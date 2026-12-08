package piv

import (
	"cmp"
	"context"
	"crypto"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/iso7816/tlv"
)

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

// ldsSecurityObject is ICAO 9303 part 10 §4.6.2.3's LDSSecurityObject.
type ldsSecurityObject struct {
	Version             int
	HashAlgorithm       pkix.AlgorithmIdentifier
	DataGroupHashValues []dataGroupHash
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
var containers = map[uint16]tlv.Tag{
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

func init() {
	for n := range lastRetired - firstRetired + 1 {
		containers[0x1001+uint16(n)] = 0x5FC10D + tlv.Tag(n) // the retired key management certificates
	}
}

// containerOf is the container ID of the object tagged t.
func containerOf(t tlv.Tag) (uint16, bool) {
	for id, tag := range containers {
		if tag == t {
			return id, true
		}
	}
	return 0, false
}

// ObjectHash is the hash the Security Object holds of a data object.
type ObjectHash struct {
	Object tlv.Tag
	Hash   []byte
}

// Contents reads the LDS Security Object the Security Object signs: its hash
// algorithm, and the hash of each object it maps. It does not check the
// signature: [SecurityObject.VerifySignature] does, and returns the same.
func (s SecurityObject) Contents() (crypto.Hash, []ObjectHash, error) {
	sd, err := cms.Parse(s.SignedData)
	if err != nil {
		return 0, nil, fmt.Errorf("piv: the Security Object: %w", err)
	}
	if !ldsContent(sd.ContentType) || sd.Content == nil {
		return 0, nil, fmt.Errorf("piv: the Security Object: content of type %v, not an LDS Security Object", sd.ContentType)
	}
	return s.hashes(sd.Content)
}

// hashes reads the LDS Security Object lds, and maps its hashes to objects.
func (s SecurityObject) hashes(content []byte) (crypto.Hash, []ObjectHash, error) {
	var lds ldsSecurityObject
	if rest, err := asn1.Unmarshal(content, &lds); err != nil || len(rest) > 0 {
		return 0, nil, fmt.Errorf("%w: the LDS Security Object: %w", ErrSignature, cmp.Or(err, errors.New("trailing data")))
	}
	var h crypto.Hash
	for hash, oid := range securityHashes {
		if oid.Equal(lds.HashAlgorithm.Algorithm) {
			h = hash
		}
	}
	if h == 0 {
		return 0, nil, fmt.Errorf("%w: a hash algorithm %v SP 800-78-5 does not list", ErrSignature, lds.HashAlgorithm.Algorithm)
	}
	hashes := make([]ObjectHash, 0, len(s.Mapping))
	for _, g := range s.Mapping {
		object, ok := containers[g.Container]
		if !ok {
			return 0, nil, fmt.Errorf("%w: data group %d maps container %04X, which SP 800-73-5 does not have", ErrSignature, g.Number, g.Container)
		}
		i := slices.IndexFunc(lds.DataGroupHashValues, func(d dataGroupHash) bool { return d.Number == int(g.Number) })
		if i < 0 {
			return 0, nil, fmt.Errorf("%w: data group %d has no hash", ErrSignature, g.Number)
		}
		hashes = append(hashes, ObjectHash{Object: object, Hash: lds.DataGroupHashValues[i].Hash})
	}
	return h, hashes, nil
}

// ContainerObject is the object of a container ID of SP 800-73-5 part 1
// table 2, such as 3000, the CHUID.
func ContainerObject(id uint16) (tlv.Tag, bool) {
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
		return 0, nil, fmt.Errorf("%w: %w", ErrSignature, err)
	}
	if !ldsContent(sd.ContentType) || sd.Content == nil {
		return 0, nil, fmt.Errorf("%w: content of type %v, not an LDS Security Object", ErrSignature, sd.ContentType)
	}
	if len(sd.Signers) != 1 {
		return 0, nil, fmt.Errorf("%w: %d signers, not one", ErrSignature, len(sd.Signers))
	}
	signers, err := sd.Verify(cms.VerifyOptions{Certificates: []*x509.Certificate{signer}})
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %w", ErrSignature, err)
	}
	if !signers[0].Equal(signer) {
		return 0, nil, fmt.Errorf("%w: signed by %v, not the CHUID's signer", ErrSignature, signers[0].Subject)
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
func (c *Card) VerifySecurityObject(ctx context.Context, opts x509.VerifyOptions) ([]tlv.Tag, error) {
	chuid, err := c.CHUID(ctx)
	if err != nil {
		return nil, err
	}
	signer, _, err := chuid.VerifySignature(opts)
	if err != nil {
		return nil, fmt.Errorf("the CHUID: %w", err)
	}
	so, err := c.Get[SecurityObject](ctx)
	if err != nil {
		return nil, err
	}
	h, hashes, err := so.VerifySignature(signer)
	if err != nil {
		return nil, fmt.Errorf("the Security Object: %w", err)
	}
	checked := make([]tlv.Tag, 0, len(hashes))
	for _, oh := range hashes {
		value, err := c.Object(ctx, oh.Object)
		if err != nil {
			return checked, fmt.Errorf("piv: object %v, which the Security Object hashes: %w", oh.Object, err)
		}
		if !hashedAs(h, oh.Hash, value, tlv.Append(nil, wrapper(oh.Object), value)) {
			return checked, fmt.Errorf("%w: object %v is not what the Security Object hashed", ErrSignature, oh.Object)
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
func NewSecurityObject(objects map[tlv.Tag][]byte, cert *x509.Certificate, key crypto.Signer, h crypto.Hash) (*SecurityObject, error) {
	oid, ok := securityHashes[h]
	if !ok {
		return nil, fmt.Errorf("piv: a Security Object hashed with %v, which SP 800-78-5 does not list", h)
	}
	type entry struct {
		container uint16
		tag       tlv.Tag
	}
	var entries []entry
	for _, t := range slices.Sorted(maps.Keys(objects)) {
		id, ok := containerOf(t)
		if !ok {
			return nil, fmt.Errorf("piv: object %v has no container ID", t)
		}
		entries = append(entries, entry{id, t})
	}
	slices.SortFunc(entries, func(a, b entry) int { return cmp.Compare(a.container, b.container) })

	so := &SecurityObject{}
	lds := ldsSecurityObject{HashAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oid}}
	for i, e := range entries {
		n := i + 1
		hh := h.New()
		hh.Write(objects[e.tag])
		so.Mapping = append(so.Mapping, DataGroup{Number: byte(n), Container: e.container})
		lds.DataGroupHashValues = append(lds.DataGroupHashValues, dataGroupHash{Number: n, Hash: hh.Sum(nil)})
	}
	content, err := asn1.Marshal(lds)
	if err != nil {
		return nil, err
	}
	so.SignedData, err = cms.Sign(content, cert, key, cms.SignOptions{
		ContentType:      OIDLDSSecurityObject,
		Hash:             h,
		OmitCertificates: true,
	})
	if err != nil {
		return nil, fmt.Errorf("piv: sign the Security Object: %w", err)
	}
	return so, nil
}
