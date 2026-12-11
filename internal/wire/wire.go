// Package wire is the PIV card command interface as SP 800-73-5 lays it out:
// the instructions, their parameters, and each data object as a struct for
// tlv.Marshal and tlv.Unmarshal, with its tags as the standard prints them.
// Package piv speaks it to a card; package pivtest answers in it.
package wire

// The instructions of SP 800-73-5 part 2 §3.
const (
	INSSelect              = 0xA4 // §3.1.1 SELECT
	INSGetData             = 0xCB // §3.1.2 GET DATA
	INSGetResponse         = 0xC0 // ISO/IEC 7816-4 GET RESPONSE
	INSVerify              = 0x20 // §3.2.1 VERIFY
	INSChangeReference     = 0x24 // §3.2.2 CHANGE REFERENCE DATA
	INSResetRetryCounter   = 0x2C // §3.2.3 RESET RETRY COUNTER
	INSGeneralAuthenticate = 0x87 // §3.2.4 GENERAL AUTHENTICATE
	INSPutData             = 0xDB // §3.3.1 PUT DATA
	INSGenerateKeyPair     = 0x47 // §3.3.2 GENERATE ASYMMETRIC KEY PAIR
)

// Their parameters.
const (
	// SelectByName is SELECT's P1: select by the application's AID.
	SelectByName = 0x04

	// GetDataP1 and GetDataP2 are GET DATA's and PUT DATA's, 3FFF: the
	// current application.
	GetDataP1 = 0x3F
	GetDataP2 = 0xFF

	// VerifyResetStatus is VERIFY's P1 that resets the security status.
	VerifyResetStatus = 0xFF
)

// AID is the PIV application's AID without its version, as a client selects
// it, SP 800-73-5 part 1 §2.2.
var AID = []byte{0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00}

// RID is NIST's registered application provider identifier, the first five
// bytes of the AID.
var RID = AID[:5]

// The layout of reference data, part 2 §2.4.3.
const (
	// PINLength is a PIN's length on the card, padded.
	PINLength = 8
	// PINPadding pads a PIN of 6 or 7 digits to PINLength.
	PINPadding = 0xFF
	// PUKLength is the PUK's length: exactly 8 bytes, of any value.
	PUKLength = 8
)

// GetData is GET DATA's data field: the tag of the object to read.
type GetData struct {
	Tag []byte `tlv:"5C"`
}

// PutData is PUT DATA's data field for every object but the Discovery Object
// and the BIT Group Template, part 2 table 10: the object's tag, and its
// value. Those two are written as they are read, in their own tags.
type PutData struct {
	Tag  []byte `tlv:"5C"`
	Data []byte `tlv:"53"`
}

// TagData is the tag GET DATA answers most objects in, and PUT DATA writes
// them in: all but the Discovery Object and the BIT Group Template, which come
// in their own.
const TagData = 0x53

// SelectAnswer is SELECT's answer, part 2 §3.1.1.
type SelectAnswer struct {
	Template ApplicationTemplate `tlv:"61"`
}

// ApplicationTemplate is the application property template, part 2 table 3.
type ApplicationTemplate struct {
	// PIX is the application's identifier after the RID, ending in its
	// version; some cards give the whole AID.
	PIX        []byte               `tlv:"4F,optional"`
	Authority  *CoexistentAuthority `tlv:"79,optional"`
	Label      string               `tlv:"50,optional"`
	URL        string               `tlv:"5F50,optional"`
	Algorithms *AlgorithmsTemplate  `tlv:"AC,optional"`
}

// CoexistentAuthority is the coexistent tag allocation authority: the RID.
type CoexistentAuthority struct {
	AID []byte `tlv:"4F"`
}

// AlgorithmsTemplate is the cryptographic algorithms the application lists,
// each an algorithm identifier, SP 800-78-5 table 9.
type AlgorithmsTemplate struct {
	Algorithms []AlgorithmID `tlv:"80"`
	Object     [1]byte       `tlv:"06"` // always 00
}

// AlgorithmID is an algorithm identifier, one byte.
type AlgorithmID byte

// CHUID is the Card Holder Unique Identifier, part 1 table 10.
type CHUID struct {
	FASCN          []byte   `tlv:"30,optional"`
	GUID           [16]byte `tlv:"34"`
	Expiry         string   `tlv:"35,optional"` // YYYYMMDD
	CardholderUUID []byte   `tlv:"36,optional"`
	Signature      []byte   `tlv:"3E,optional"`
	ErrorDetection []byte   `tlv:"FE,optional"`
}

// ExpiryLayout is the CHUID's expiration date, as time.Parse takes it.
const ExpiryLayout = "20060102"

// Discovery is the Discovery Object, part 1 table 19.
type Discovery struct {
	AID       []byte  `tlv:"4F,optional"`
	PINPolicy [2]byte `tlv:"5F2F"`
}

// The PIN usage policy's first byte, which reference data satisfies the
// application's access rules, part 1 §3.3.2.
const (
	PolicyApplicationPIN = 0x40
	PolicyGlobalPIN      = 0x20
	PolicyOCC            = 0x10
	PolicyVCI            = 0x08
	PolicyNoPairingCode  = 0x04 // the VCI is established without the pairing code
)

// The PIN usage policy's second byte, which PIN comes first.
const (
	PolicyGlobalPINFirst      = 0x20
	PolicyApplicationPINFirst = 0x10
)

// Certificate is a certificate object, part 1 tables 11, 16 to 18, and 21
// to 40.
type Certificate struct {
	Certificate    []byte `tlv:"70"`
	CertInfo       byte   `tlv:"71,optional"`
	MSCUID         []byte `tlv:"72,optional"`
	ErrorDetection []byte `tlv:"FE,optional"`
}

// CertInfoCompressed is the CertInfo bit that says the certificate is
// gzip-compressed.
const CertInfoCompressed = 0x01

// Authentication is GENERAL AUTHENTICATE's data field and answer: the dynamic
// authentication template, part 2 §3.2.4, of the layout T.
type Authentication[T any] struct {
	Template T `tlv:"7C"`
}

// AuthenticationTemplate is part 2 table 7, its objects in the table's order,
// as Appendix A.1 and A.2 send them to authenticate the administrator. An
// empty, non-nil field asks the card for that object.
type AuthenticationTemplate struct {
	Witness        []byte `tlv:"80,optional"`
	Challenge      []byte `tlv:"81,optional"`
	Response       []byte `tlv:"82,optional"`
	Exponentiation []byte `tlv:"85,optional"`
}

// KeyTemplate is table 7 as Appendix A.3 to A.5 send it to a key: the request
// for a response first, then what it is a response to.
type KeyTemplate struct {
	Response       []byte `tlv:"82"`
	Challenge      []byte `tlv:"81,optional"`
	Exponentiation []byte `tlv:"85,optional"`
}

// Request is an empty object, which asks the card for one, as "82 00" asks
// for a response.
var Request = []byte{}

// AdministrationKey is the key reference of the PIV Card Application
// Administration Key, part 1 table 4: the card's administration key.
const AdministrationKey = 0x9B

// SecureMessagingKey is the PIV Secure Messaging key's reference, part 1
// table 4b.
const SecureMessagingKey = 0x04

// The tags of GENERATE ASYMMETRIC KEY PAIR's data field, part 2 table 11,
// and of its answer, table 12, for a command that adds elements of a card
// maker's to the template.
const (
	TagControlReferenceTemplate = 0xAC
	TagPublicKey                = 0x7F49
)

// GenerateKeyPair is GENERATE ASYMMETRIC KEY PAIR's data field, part 2 table
// 11.
type GenerateKeyPair struct {
	Template ControlReferenceTemplate `tlv:"AC"`
}

// ControlReferenceTemplate names the key to generate.
type ControlReferenceTemplate struct {
	Mechanism AlgorithmID `tlv:"80"`
	Parameter []byte      `tlv:"81,optional"`
}

// PublicKey is GENERATE ASYMMETRIC KEY PAIR's answer, part 2 table 12: an RSA
// key's modulus and exponent, or an ECC key's point, 04 ‖ X ‖ Y.
type PublicKey struct {
	Template PublicKeyTemplate `tlv:"7F49"`
}

// PublicKeyTemplate is the public key's data objects.
type PublicKeyTemplate struct {
	Modulus  []byte `tlv:"81,optional"`
	Exponent []byte `tlv:"82,optional"`
	Point    []byte `tlv:"86,optional"`
}

// CapabilityContainer is the Card Capability Container, part 1 table 9. An
// element of no value is written as one: most are present and empty.
type CapabilityContainer struct {
	CardIdentifier         []byte `tlv:"F0,optional"`
	ContainerVersion       []byte `tlv:"F1,optional"`
	GrammarVersion         []byte `tlv:"F2,optional"`
	ApplicationsCardURL    []byte `tlv:"F3,optional"`
	PKCS15                 []byte `tlv:"F4,optional"`
	DataModel              []byte `tlv:"F5,optional"` // one byte, mandatory
	AccessControlRuleTable []byte `tlv:"F6,optional"`
	CardAPDUs              []byte `tlv:"F7,optional"`
	Redirection            []byte `tlv:"FA,optional"`
	CapabilityTuples       []byte `tlv:"FB,optional"`
	StatusTuples           []byte `tlv:"FC,optional"`
	NextCCC                []byte `tlv:"FD,optional"`
	ErrorDetection         []byte `tlv:"FE,optional"`
}

// PrintedInformation is part 1 table 15.
//
// Every element is optional here so that a card that leaves a mandatory one
// out can still be read; package piv says what is missing, and writes them
// all.
type PrintedInformation struct {
	Name                     []byte `tlv:"01,optional"`
	EmployeeAffiliation      []byte `tlv:"02,optional"`
	Expiry                   []byte `tlv:"04,optional"` // YYYYMMMDD, such as 2030JAN01
	AgencyCardSerialNumber   []byte `tlv:"05,optional"`
	IssuerIdentification     []byte `tlv:"06,optional"`
	OrganizationAffiliation1 []byte `tlv:"07,optional"`
	OrganizationAffiliation2 []byte `tlv:"08,optional"`
	ErrorDetection           []byte `tlv:"FE,optional"`
}

// PrintedExpiryLayout is Printed Information's expiration date, as time.Parse
// takes it once its month is in title case.
const PrintedExpiryLayout = "2006Jan02"

// KeyHistory is the Key History Object, part 1 table 20.
// Its counts are optional here, as the Printed Information's elements are.
type KeyHistory struct {
	OnCardCerts    []byte `tlv:"C1,optional"` // one byte
	OffCardCerts   []byte `tlv:"C2,optional"` // one byte
	OffCardCertURL string `tlv:"F3,optional"`
	ErrorDetection []byte `tlv:"FE,optional"`
}

// SecurityObject is part 1 table 13: the DG-number-to-container-ID mapping,
// three bytes for each object, and the LDS Security Object, a CMS SignedData.
type SecurityObject struct {
	Mapping        []byte `tlv:"BA"`
	SignedData     []byte `tlv:"BB"`
	ErrorDetection []byte `tlv:"FE,optional"`
}

// Biometric is the fingerprints, facial image and iris images objects, part 1
// tables 12, 14 and 41: a CBEFF record of SP 800-76.
type Biometric struct {
	Record         []byte `tlv:"BC"`
	ErrorDetection []byte `tlv:"FE,optional"`
}

// BiometricGroup is the BIT Group Template's value, part 1 table 42.
type BiometricGroup struct {
	Fingers byte     `tlv:"02"`
	BITs    [][]byte `tlv:"7F60"`
}

// SecureMessagingSigner is the Secure Messaging Certificate Signer, part 1
// table 43.
type SecureMessagingSigner struct {
	Certificate     []byte `tlv:"70"`
	CertInfo        byte   `tlv:"71,optional"`
	IntermediateCVC []byte `tlv:"7F21,optional"`
	ErrorDetection  []byte `tlv:"FE,optional"`
}

// PairingCode is the Pairing Code Reference Data Container, part 1 table 44.
type PairingCode struct {
	Code           string `tlv:"99"`
	ErrorDetection []byte `tlv:"FE,optional"`
}
