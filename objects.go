package piv

import (
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv/internal/wire"
)

// empty is a data element of no value, which Marshal writes as one.
var empty = wire.Request

// orEmpty is b, or an element of no value where b is nil.
func orEmpty(b []byte) []byte {
	if b == nil {
		return empty
	}
	return b
}

// DataModelPIV is the Card Capability Container's registered data model
// number for PIV, SP 800-73-5 part 1 §3.1.1.
const DataModelPIV = 0x10

// CapabilityContainer is the Card Capability Container, SP 800-73-5 part 1
// table 9. Its elements are as the card holds them; those of fixed size may
// be of no value, which is the zero value here.
type CapabilityContainer struct {
	CardIdentifier         []byte // F0: 21 bytes, or none
	ContainerVersion       []byte // F1: 1 byte, or none
	GrammarVersion         []byte // F2: 1 byte, or none
	ApplicationsCardURL    []byte // F3: up to 128 bytes
	PKCS15                 []byte // F4: 1 byte, or none
	DataModel              byte   // F5: DataModelPIV
	AccessControlRuleTable []byte // F6: 17 bytes, or none

	conformed // how it departs from part 1, as it was read
}

// Tag is the Card Capability Container's.
func (CapabilityContainer) Tag() tlv.Tag { return ObjectCapability }

// MarshalBinary writes every element of table 9, the empty ones included.
func (c CapabilityContainer) MarshalBinary() ([]byte, error) { //nolint:gocritic // a value receiver, so that a value is a DataObject, as every other is
	for _, f := range []struct {
		name  string
		value []byte
		sizes []int
	}{
		{"the card identifier (F0)", c.CardIdentifier, []int{0, 21}},
		{"the container version (F1)", c.ContainerVersion, []int{0, 1}},
		{"the grammar version (F2)", c.GrammarVersion, []int{0, 1}},
		{"PKCS#15 (F4)", c.PKCS15, []int{0, 1}},
		{"the access control rule table (F6)", c.AccessControlRuleTable, []int{0, 17}},
	} {
		if len(f.value) != f.sizes[0] && len(f.value) != f.sizes[1] {
			return nil, fmt.Errorf("%w: %s of %d bytes, not %d or %d", ErrTooLong, f.name, len(f.value), f.sizes[0], f.sizes[1])
		}
	}
	if err := limit("the applications CardURL (F3)", c.ApplicationsCardURL, 128); err != nil {
		return nil, err
	}
	return tlv.Marshal(wire.CapabilityContainer{
		CardIdentifier:         orEmpty(c.CardIdentifier),
		ContainerVersion:       orEmpty(c.ContainerVersion),
		GrammarVersion:         orEmpty(c.GrammarVersion),
		ApplicationsCardURL:    orEmpty(c.ApplicationsCardURL),
		PKCS15:                 orEmpty(c.PKCS15),
		DataModel:              []byte{c.DataModel},
		AccessControlRuleTable: orEmpty(c.AccessControlRuleTable),
		CardAPDUs:              empty,
		Redirection:            empty,
		CapabilityTuples:       empty,
		StatusTuples:           empty,
		NextCCC:                empty,
		ErrorDetection:         empty,
	})
}

// UnmarshalBinary reads the elements of table 9. One that leaves the data
// model number out is read as far as it goes, and [Conformance] says how.
func (c *CapabilityContainer) UnmarshalBinary(value []byte) error {
	var w wire.CapabilityContainer
	if err := tlv.Unmarshal(value, &w); err != nil {
		return err
	}
	*c = CapabilityContainer{
		CardIdentifier:         clone(w.CardIdentifier),
		ContainerVersion:       clone(w.ContainerVersion),
		GrammarVersion:         clone(w.GrammarVersion),
		ApplicationsCardURL:    clone(w.ApplicationsCardURL),
		PKCS15:                 clone(w.PKCS15),
		AccessControlRuleTable: clone(w.AccessControlRuleTable),
	}
	check := conformance{object: ObjectCapability}
	check.require("the registered data model number (F5)", w.DataModel)
	if len(w.DataModel) == 1 {
		c.DataModel = w.DataModel[0]
	} else if w.DataModel != nil {
		check.notef("the registered data model number (F5) is %d bytes, not 1", len(w.DataModel))
	}
	c.conformed = check.result()
	return nil
}

// clone is b's copy, or nil for an element of no value.
func clone(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return append([]byte(nil), b...)
}

// PrintedInformation is what is printed on the card, SP 800-73-5 part 1 table
// 15. The card releases it only after the PIN is verified.
type PrintedInformation struct {
	Name                     string    // 01: up to 125 bytes
	EmployeeAffiliation      string    // 02: up to 20
	Expiry                   time.Time // 04: the date, YYYYMMMDD on the card
	AgencyCardSerialNumber   string    // 05: up to 20
	IssuerIdentification     string    // 06: up to 15
	OrganizationAffiliation1 string    // 07: up to 20, optional
	OrganizationAffiliation2 string    // 08: up to 20, optional

	conformed // how it departs from part 1, as it was read
}

// Tag is the Printed Information's.
func (PrintedInformation) Tag() tlv.Tag { return ObjectPrintedInformation }

// MarshalBinary writes the elements of table 15. One without an expiry
// date fails, since the element is mandatory.
func (p PrintedInformation) MarshalBinary() ([]byte, error) {
	if p.Expiry.IsZero() {
		return nil, errors.New("piv: printed information without its expiration date")
	}
	for _, f := range []struct {
		name, value string
		most        int
	}{
		{"the name (01)", p.Name, 125},
		{"the employee affiliation (02)", p.EmployeeAffiliation, 20},
		{"the agency card serial number (05)", p.AgencyCardSerialNumber, 20},
		{"the issuer identification (06)", p.IssuerIdentification, 15},
		{"the organization affiliation (07)", p.OrganizationAffiliation1, 20},
		{"the organization affiliation (08)", p.OrganizationAffiliation2, 20},
	} {
		if err := limit(f.name, []byte(f.value), f.most); err != nil {
			return nil, err
		}
	}
	return tlv.Marshal(wire.PrintedInformation{
		Name:                     orEmpty([]byte(p.Name)),
		EmployeeAffiliation:      orEmpty([]byte(p.EmployeeAffiliation)),
		Expiry:                   []byte(strings.ToUpper(p.Expiry.Format(wire.PrintedExpiryLayout))),
		AgencyCardSerialNumber:   orEmpty([]byte(p.AgencyCardSerialNumber)),
		IssuerIdentification:     orEmpty([]byte(p.IssuerIdentification)),
		OrganizationAffiliation1: optionalText(p.OrganizationAffiliation1),
		OrganizationAffiliation2: optionalText(p.OrganizationAffiliation2),
		ErrorDetection:           empty,
	})
}

// optionalText is an optional element of s, or none where s is empty.
func optionalText(s string) []byte {
	if s == "" {
		return nil
	}
	return []byte(s)
}

// UnmarshalBinary reads the elements of table 15. One that leaves a
// mandatory element out, or holds a date that is not YYYYMMMDD, is read as
// far as it goes, and [Conformance] says how.
func (p *PrintedInformation) UnmarshalBinary(value []byte) error {
	var w wire.PrintedInformation
	if err := tlv.Unmarshal(value, &w); err != nil {
		return err
	}
	*p = PrintedInformation{
		Name:                     string(w.Name),
		EmployeeAffiliation:      string(w.EmployeeAffiliation),
		AgencyCardSerialNumber:   string(w.AgencyCardSerialNumber),
		IssuerIdentification:     string(w.IssuerIdentification),
		OrganizationAffiliation1: string(w.OrganizationAffiliation1),
		OrganizationAffiliation2: string(w.OrganizationAffiliation2),
	}
	check := conformance{object: ObjectPrintedInformation}
	check.require("the name (01)", w.Name)
	check.require("the employee affiliation (02)", w.EmployeeAffiliation)
	check.require("the expiration date (04)", w.Expiry)
	check.require("the agency card serial number (05)", w.AgencyCardSerialNumber)
	check.require("the issuer identification (06)", w.IssuerIdentification)
	if w.Expiry != nil {
		expiry, err := parsePrintedDate(string(w.Expiry))
		if err != nil {
			check.notef("%v", err)
		}
		p.Expiry = expiry
	}
	p.conformed = check.result()
	return nil
}

// parsePrintedDate reads a date as YYYYMMMDD, such as 2030JAN01.
func parsePrintedDate(s string) (time.Time, error) {
	if len(s) != len(wire.PrintedExpiryLayout) {
		return time.Time{}, fmt.Errorf("the expiration date %q is not YYYYMMMDD", s)
	}
	// time.Parse takes the month as Jan, the card holds JAN.
	t, err := time.Parse(wire.PrintedExpiryLayout, s[:4]+s[4:5]+strings.ToLower(s[5:7])+s[7:])
	if err != nil {
		return time.Time{}, fmt.Errorf("the expiration date %q is not YYYYMMMDD", s)
	}
	return t, nil
}

// KeyHistory is the Key History Object, SP 800-73-5 part 1 table 20: how many
// retired key management keys the card holds, with their certificates on the
// card or elsewhere.
type KeyHistory struct {
	OnCardCerts    int    // C1: keys whose certificates are on the card
	OffCardCerts   int    // C2: keys whose certificates are not
	OffCardCertURL string // F3: where those are; there if OffCardCerts is not 0

	conformed // how it departs from part 1, as it was read
}

// Tag is the Key History Object's.
func (KeyHistory) Tag() tlv.Tag { return ObjectKeyHistory }

// MarshalBinary writes the elements of table 20, checking footnote 25: a URL
// where some certificates are off the card, and none where the card holds no
// retired keys.
func (k KeyHistory) MarshalBinary() ([]byte, error) {
	switch {
	case k.OnCardCerts < 0 || k.OffCardCerts < 0 || k.OnCardCerts+k.OffCardCerts > lastRetired-firstRetired+1:
		return nil, fmt.Errorf("piv: key history of %d and %d keys; the card has 20 retired slots", k.OnCardCerts, k.OffCardCerts)
	case k.OffCardCerts > 0 && k.OffCardCertURL == "":
		return nil, errors.New("piv: key history with certificates off the card, and no URL for them")
	case k.OnCardCerts == 0 && k.OffCardCerts == 0 && k.OffCardCertURL != "":
		return nil, errors.New("piv: key history with a URL, and no keys")
	}
	if err := limit("the off-card certificate URL (F3)", []byte(k.OffCardCertURL), 118); err != nil {
		return nil, err
	}
	return tlv.Marshal(wire.KeyHistory{
		OnCardCerts:    []byte{byte(k.OnCardCerts)},  //nolint:gosec // checked above
		OffCardCerts:   []byte{byte(k.OffCardCerts)}, //nolint:gosec // checked above
		OffCardCertURL: k.OffCardCertURL,
		ErrorDetection: empty,
	})
}

// UnmarshalBinary reads the elements of table 20. One that leaves a count
// out is read as far as it goes, and [Conformance] says how.
func (k *KeyHistory) UnmarshalBinary(value []byte) error {
	var w wire.KeyHistory
	if err := tlv.Unmarshal(value, &w); err != nil {
		return err
	}
	*k = KeyHistory{OffCardCertURL: w.OffCardCertURL}
	check := conformance{object: ObjectKeyHistory}
	for _, f := range []struct {
		name    string
		element []byte
		into    *int
	}{
		{"keysWithOnCardCerts (C1)", w.OnCardCerts, &k.OnCardCerts},
		{"keysWithOffCardCerts (C2)", w.OffCardCerts, &k.OffCardCerts},
	} {
		switch {
		case f.element == nil:
			check.require(f.name, nil)
		case len(f.element) != 1:
			check.notef("%s is %d bytes, not 1", f.name, len(f.element))
		default:
			*f.into = int(f.element[0])
		}
	}
	k.conformed = check.result()
	return nil
}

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
func (SecurityObject) Tag() tlv.Tag { return ObjectSecurityObject }

// MarshalBinary writes the elements of table 13.
func (s SecurityObject) MarshalBinary() ([]byte, error) {
	mapping := make([]byte, 0, 3*len(s.Mapping))
	for _, g := range s.Mapping {
		mapping = binary.BigEndian.AppendUint16(append(mapping, g.Number), g.Container)
	}
	if err := limit("the mapping (BA)", mapping, 30); err != nil {
		return nil, err
	}
	return tlv.Marshal(wire.SecurityObject{Mapping: mapping, SignedData: s.SignedData, ErrorDetection: empty})
}

// UnmarshalBinary reads the elements of table 13.
func (s *SecurityObject) UnmarshalBinary(value []byte) error {
	var w wire.SecurityObject
	if err := tlv.Unmarshal(value, &w); err != nil {
		return err
	}
	if len(w.Mapping)%3 != 0 {
		return fmt.Errorf("a mapping of %d bytes, not three for each object", len(w.Mapping))
	}
	*s = SecurityObject{SignedData: clone(w.SignedData)}
	for g := range len(w.Mapping) / 3 {
		b := w.Mapping[3*g:]
		s.Mapping = append(s.Mapping, DataGroup{Number: b[0], Container: binary.BigEndian.Uint16(b[1:3])})
	}
	return nil
}

// BiometricGroup is the Biometric Information Templates Group Template, SP
// 800-73-5 part 1 table 42: the fingers on-card comparison takes, and a BIT
// for each, as ISO/IEC 7816-11 lays it out.
type BiometricGroup struct {
	Fingers byte     // 02: one or two
	BITs    [][]byte // 7F60: the value of each BIT
}

// Tag is the BIT Group Template's.
func (BiometricGroup) Tag() tlv.Tag { return ObjectBiometricGroup }

// MarshalBinary writes the elements of table 42.
func (g BiometricGroup) MarshalBinary() ([]byte, error) {
	if len(g.BITs) < 1 || len(g.BITs) > 2 {
		return nil, fmt.Errorf("piv: a BIT group of %d BITs, not one or two", len(g.BITs))
	}
	return tlv.Marshal(wire.BiometricGroup{Fingers: g.Fingers, BITs: g.BITs})
}

// UnmarshalBinary reads the elements of table 42.
func (g *BiometricGroup) UnmarshalBinary(value []byte) error {
	var w wire.BiometricGroup
	if err := tlv.Unmarshal(value, &w); err != nil {
		return err
	}
	*g = BiometricGroup{Fingers: w.Fingers}
	for _, b := range w.BITs {
		g.BITs = append(g.BITs, clone(b))
	}
	return nil
}

// SecureMessagingSigner is the Secure Messaging Certificate Signer, SP
// 800-73-5 part 1 table 43: the certificate for content signing that signed
// the card's secure messaging CVC, and the intermediate CVC, where that
// certificate's key did not sign it directly.
type SecureMessagingSigner struct {
	Certificate     *x509.Certificate
	IntermediateCVC []byte // 7F21's value, uncompressed, or nil
}

// Tag is the Secure Messaging Certificate Signer's.
func (SecureMessagingSigner) Tag() tlv.Tag { return ObjectSecureMessagingSigner }

// MarshalBinary writes the elements of table 43, the certificate
// uncompressed.
func (s SecureMessagingSigner) MarshalBinary() ([]byte, error) {
	if s.Certificate == nil {
		return nil, errors.New("piv: a secure messaging signer without its certificate")
	}
	return tlv.Marshal(wire.SecureMessagingSigner{Certificate: s.Certificate.Raw, IntermediateCVC: s.IntermediateCVC, ErrorDetection: empty})
}

// UnmarshalBinary reads the elements of table 43, inflating a compressed
// certificate.
func (s *SecureMessagingSigner) UnmarshalBinary(value []byte) error {
	var w wire.SecureMessagingSigner
	if err := tlv.Unmarshal(value, &w); err != nil {
		return err
	}
	cert, err := certificateOf(w.Certificate, w.CertInfo)
	if err != nil {
		return err
	}
	*s = SecureMessagingSigner{Certificate: cert, IntermediateCVC: clone(w.IntermediateCVC)}
	return nil
}

// PairingCode is the Pairing Code Reference Data Container, SP 800-73-5 part 1
// table 44: the code that pairs a client with the card's virtual contact
// interface. The card releases it only after the PIN is verified.
type PairingCode struct {
	Code string // 99: eight ASCII digits
}

// Tag is the Pairing Code Reference Data Container's.
func (PairingCode) Tag() tlv.Tag { return ObjectPairingCode }

// MarshalBinary writes the element of table 44.
func (p PairingCode) MarshalBinary() ([]byte, error) {
	if !pairingCode(p.Code) {
		return nil, fmt.Errorf("%w: a pairing code is eight ASCII digits", ErrReferenceData)
	}
	return tlv.Marshal(wire.PairingCode{Code: p.Code, ErrorDetection: empty})
}

// UnmarshalBinary reads the element of table 44.
func (p *PairingCode) UnmarshalBinary(value []byte) error {
	var w wire.PairingCode
	if err := tlv.Unmarshal(value, &w); err != nil {
		return err
	}
	if !pairingCode(w.Code) {
		return fmt.Errorf("a pairing code of %q, not eight ASCII digits", w.Code)
	}
	*p = PairingCode{Code: w.Code}
	return nil
}

// pairingCode reports whether s is a pairing code: eight ASCII digits, SP
// 800-73-5 part 2 §2.4.3.
func pairingCode(s string) bool {
	if len(s) != 8 {
		return false
	}
	for _, d := range []byte(s) {
		if d < '0' || d > '9' {
			return false
		}
	}
	return true
}

// Fingerprints is the Cardholder Fingerprints object, SP 800-73-5 part 1
// table 12: a CBEFF record of SP 800-76. The card releases it only after the
// PIN is verified.
type Fingerprints struct {
	Record []byte // BC
}

// FacialImage is the Cardholder Facial Image object, part 1 table 14.
type FacialImage struct {
	Record []byte // BC
}

// IrisImages is the Cardholder Iris Images object, part 1 table 41.
type IrisImages struct {
	Record []byte // BC
}

// Tag is the Cardholder Fingerprints object's.
func (Fingerprints) Tag() tlv.Tag { return ObjectFingerprints }

// Tag is the Cardholder Facial Image object's.
func (FacialImage) Tag() tlv.Tag { return ObjectFacialImage }

// Tag is the Cardholder Iris Images object's.
func (IrisImages) Tag() tlv.Tag { return ObjectIrisImages }

// MarshalBinary writes the record.
func (f Fingerprints) MarshalBinary() ([]byte, error) { return marshalBiometric(f.Record) }

// MarshalBinary writes the record.
func (f FacialImage) MarshalBinary() ([]byte, error) { return marshalBiometric(f.Record) }

// MarshalBinary writes the record.
func (i IrisImages) MarshalBinary() ([]byte, error) { return marshalBiometric(i.Record) }

// UnmarshalBinary reads the record.
func (f *Fingerprints) UnmarshalBinary(value []byte) (err error) {
	f.Record, err = unmarshalBiometric(value)
	return err
}

// UnmarshalBinary reads the record.
func (f *FacialImage) UnmarshalBinary(value []byte) (err error) {
	f.Record, err = unmarshalBiometric(value)
	return err
}

// UnmarshalBinary reads the record.
func (i *IrisImages) UnmarshalBinary(value []byte) (err error) {
	i.Record, err = unmarshalBiometric(value)
	return err
}

func marshalBiometric(record []byte) ([]byte, error) {
	return tlv.Marshal(wire.Biometric{Record: orEmpty(record), ErrorDetection: empty})
}

func unmarshalBiometric(value []byte) ([]byte, error) {
	var w wire.Biometric
	if err := tlv.Unmarshal(value, &w); err != nil {
		return nil, err
	}
	return clone(w.Record), nil
}
