// Package biometric reads and writes the biometric data of a PIV card as SP
// 800-76-2 lays it out: a CBEFF record of Patron Format PIV, its header, the
// biometric data block and the signature block, §9; the records the data
// blocks hold, fingerprint minutiae (INCITS 378), facial images (INCITS 385)
// and iris images (ISO/IEC 19794-6), as SP 800-76-2 profiles them; and the
// Biometric Information Templates of on-card comparison, table 7.
//
// It decodes; it does not compare. Matching two fingerprints or faces is a
// matcher's work, not a card's.
package biometric

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// ErrMalformed is a record this package cannot read.
var ErrMalformed = errors.New("biometric: malformed")

// Type is a CBEFF biometric type: which modality, SP 800-76-2 table 15.
type Type uint32

// The modalities of SP 800-76-2 table 15.
const (
	TypeFacial      Type = 0x000002
	TypeFingerprint Type = 0x000008
	TypeIris        Type = 0x000010
)

// The CBEFF BDB format owners and types of SP 800-76-2 table 15.
const (
	OwnerINCITS = 0x001B // INCITS Technical Committee M1, Biometrics
	OwnerSC37   = 0x0101 // ISO/IEC JTC 1/SC 37, Biometrics

	FormatFingerprintImage = 0x0401 // INCITS 381
	FormatMinutiae         = 0x0201 // INCITS 378
	FormatFacial           = 0x0501 // INCITS 385
	FormatIris             = 0x0009 // ISO/IEC 19794-6

	// FormatOnCardComparison is the compact card format of ISO/IEC 19794-2
	// that a BIT names, SP 800-76-2 table 7.
	FormatOnCardComparison = 0x0005
)

// The SBH security options of SP 800-76-2 table 14, note 2.
const (
	SecuritySigned          = 0x0D // signed, not encrypted
	SecuritySignedEncrypted = 0x0F // signed and encrypted
)

// patronVersion is Patron Format PIV's header version, table 14.
const patronVersion = 0x03

// header is the CBEFF header of Patron Format PIV, SP 800-76-2 table 14, as
// it is laid out: 88 bytes, big-endian.
type header struct {
	Version         uint8
	SecurityOptions uint8
	BDBLength       uint32
	SBLength        uint16
	FormatOwner     uint16
	FormatType      uint16
	Created         [8]byte  // YYYYMMDDhhmmssZ, note 4
	Validity        [16]byte // two such dates, note 5
	Type            [3]byte
	DataType        uint8
	Quality         int8
	Creator         [18]byte // printable ASCII, then 0, note 6
	FASCN           [25]byte
	Reserved        [4]byte
}

// HeaderLength is the CBEFF header's length, SP 800-76-2 table 14.
const HeaderLength = 88

// Header is the CBEFF header of a PIV biometric record, SP 800-76-2 table 14.
type Header struct {
	SecurityOptions byte   // SecuritySigned, or SecuritySignedEncrypted
	FormatOwner     uint16 // OwnerINCITS or OwnerSC37
	FormatType      uint16 // FormatMinutiae, FormatFacial, FormatIris...
	Created         time.Time
	ValidFrom       time.Time
	ValidUntil      time.Time
	Type            Type
	DataType        byte // the degree of processing, CBEFF 5.2.1.7
	Quality         int8 // -2 to 100
	Creator         string
	FASCN           [25]byte
}

// Signed reports whether the header's security options say the record is
// signed: their bit 01, which SecuritySigned and SecuritySignedEncrypted
// set.
func (h Header) Signed() bool { return h.SecurityOptions&0x01 != 0 }

// Encrypted reports whether the header's security options say the record's
// data is encrypted: their bit 02, which SecuritySignedEncrypted sets.
func (h Header) Encrypted() bool { return h.SecurityOptions&0x02 != 0 }

// Record is a CBEFF record of a PIV card: SP 800-76-2 table 13's header,
// biometric data block and signature block.
type Record struct {
	Header         Header
	Data           []byte // the biometric data block: a record of the header's format
	SignatureBlock []byte // a CMS SignedData, SP 800-76-2 §9.3

	signed []byte // the header and data block as read, which the signature signs
}

// Parse reads a CBEFF record.
func Parse(b []byte) (*Record, error) {
	var h header
	if _, err := binary.Decode(b, binary.BigEndian, &h); err != nil {
		return nil, fmt.Errorf("%w: a CBEFF header of %d bytes, not %d", ErrMalformed, len(b), HeaderLength)
	}
	if h.Version != patronVersion {
		return nil, fmt.Errorf("%w: patron header version %#02x, not Patron Format PIV's %#02x", ErrMalformed, h.Version, patronVersion)
	}
	if uint64(HeaderLength)+uint64(h.BDBLength)+uint64(h.SBLength) != uint64(len(b)) {
		return nil, fmt.Errorf("%w: a header of %d, data of %d and signature of %d bytes in a record of %d",
			ErrMalformed, HeaderLength, h.BDBLength, h.SBLength, len(b))
	}
	end := HeaderLength + int(h.BDBLength)
	r := &Record{
		Header: Header{
			SecurityOptions: h.SecurityOptions,
			FormatOwner:     h.FormatOwner,
			FormatType:      h.FormatType,
			Type:            Type(uint32(h.Type[0])<<16 | uint32(h.Type[1])<<8 | uint32(h.Type[2])),
			DataType:        h.DataType,
			Quality:         h.Quality,
			Creator:         cString(h.Creator[:]),
			FASCN:           h.FASCN,
		},
		Data:           bytes.Clone(b[HeaderLength:end]),
		SignatureBlock: bytes.Clone(b[end:]),
		signed:         bytes.Clone(b[:end]),
	}
	var err error
	if r.Header.Created, err = parseDate(h.Created[:]); err != nil {
		return nil, fmt.Errorf("%w: the creation date: %w", ErrMalformed, err)
	}
	if r.Header.ValidFrom, err = parseDate(h.Validity[:8]); err != nil {
		return nil, fmt.Errorf("%w: the validity period: %w", ErrMalformed, err)
	}
	if r.Header.ValidUntil, err = parseDate(h.Validity[8:]); err != nil {
		return nil, fmt.Errorf("%w: the validity period: %w", ErrMalformed, err)
	}
	return r, nil
}

// Signed is what the record's signature signs: its header, the signature
// block's length in it, and its data block, SP 800-76-2 table 14 note 3. For
// a record Parse read, it is the bytes as read.
func (r *Record) Signed() ([]byte, error) {
	if r.signed != nil {
		return r.signed, nil
	}
	b, err := r.appendHeader(nil, len(r.SignatureBlock))
	return append(b, r.Data...), err
}

// MarshalBinary writes the record: header, data block and signature block.
func (r *Record) MarshalBinary() ([]byte, error) {
	b, err := r.appendHeader(nil, len(r.SignatureBlock))
	if err != nil {
		return nil, err
	}
	return append(append(b, r.Data...), r.SignatureBlock...), nil
}

// appendHeader appends the header, for a signature block of sbLength bytes.
func (r *Record) appendHeader(b []byte, sbLength int) ([]byte, error) {
	if sbLength > 0xFFFF || len(r.Data) > 0xFFFFFFFF {
		return nil, fmt.Errorf("%w: a data block of %d bytes and a signature of %d", ErrMalformed, len(r.Data), sbLength)
	}
	if len(r.Header.Creator) > 17 {
		return nil, fmt.Errorf("%w: a creator of %d bytes, at most 17", ErrMalformed, len(r.Header.Creator))
	}
	h := header{
		Version:         patronVersion,
		SecurityOptions: r.Header.SecurityOptions,
		BDBLength:       uint32(len(r.Data)),
		SBLength:        uint16(sbLength),
		FormatOwner:     r.Header.FormatOwner,
		FormatType:      r.Header.FormatType,
		Type:            [3]byte{byte(r.Header.Type >> 16), byte(r.Header.Type >> 8), byte(r.Header.Type)},
		DataType:        r.Header.DataType,
		Quality:         r.Header.Quality,
		FASCN:           r.Header.FASCN,
	}
	copy(h.Creator[:], r.Header.Creator)
	h.Created = appendDate(r.Header.Created)
	from, until := appendDate(r.Header.ValidFrom), appendDate(r.Header.ValidUntil)
	copy(h.Validity[:8], from[:])
	copy(h.Validity[8:], until[:])
	return binary.Append(b, binary.BigEndian, h)
}

// Sign signs the record with sign, which makes a signature block of what it
// is given, as SP 800-76-2 table 14 note 3 has it: the header holds the
// signature block's length, which is not known until it is made, so it is
// made again until the length it was made for is its own. An RSA signature
// settles at the second; an ECDSA one, whose DER varies by a byte or two, in a
// few more.
func (r *Record) Sign(sign func(content []byte) ([]byte, error)) error {
	r.signed = nil
	length := 0
	for range signAttempts {
		content, err := r.appendHeader(nil, length)
		if err != nil {
			return err
		}
		sb, err := sign(append(content, r.Data...))
		if err != nil {
			return err
		}
		if len(sb) == length {
			r.SignatureBlock = sb
			return nil
		}
		length = len(sb)
	}
	return errors.New("biometric: the signature's length does not settle")
}

// signAttempts bounds Sign: an ECDSA signature's length repeats about one
// time in three, so this many fail to settle about once in a million million.
const signAttempts = 64

// The date of SP 800-76-2 table 14 note 4: YYYYMMDDhhmmssZ, each pair a byte,
// the Z an ASCII Z for UTC.
const dateLength = 8

func parseDate(b []byte) (time.Time, error) {
	if [dateLength]byte(b) == [dateLength]byte{} {
		return time.Time{}, nil // none given
	}
	if b[7] != 'Z' {
		return time.Time{}, errors.New("a date not in UTC (Z)")
	}
	if b[1] >= 100 {
		return time.Time{}, fmt.Errorf("% X is not a date", b)
	}
	t := time.Date(int(b[0])*100+int(b[1]), time.Month(b[2]), int(b[3]), int(b[4]), int(b[5]), int(b[6]), 0, time.UTC)
	if t.Month() != time.Month(b[2]) || t.Day() != int(b[3]) || t.Hour() != int(b[4]) || t.Minute() != int(b[5]) || t.Second() != int(b[6]) {
		return time.Time{}, fmt.Errorf("% X is not a date", b)
	}
	return t, nil
}

func appendDate(t time.Time) [dateLength]byte {
	if t.IsZero() {
		return [dateLength]byte{}
	}
	t = t.UTC()
	return [dateLength]byte{
		byte(t.Year() / 100), byte(t.Year() % 100), byte(t.Month()), byte(t.Day()),
		byte(t.Hour()), byte(t.Minute()), byte(t.Second()), 'Z',
	}
}

// cString is b up to its first 0, as note 6 has the creator.
func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}
