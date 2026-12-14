package biometric

import (
	"fmt"

	"github.com/smartcard-go/iso7816/tlv"
)

// BIT is a Biometric Information Template of on-card comparison, SP
// 800-76-2 table 7: the finger it compares, and how.
type BIT struct {
	Reference byte `tlv:"83"` // the reference data VERIFY names: 96 or 97
	Header    BHT  `tlv:"A1"`
}

// BHT is a Biometric Header Template of ISO/IEC 19785-3, table 7.
type BHT struct {
	Type        byte                `tlv:"81"`          // 08: fingerprint
	Subtype     byte                `tlv:"82,optional"` // the finger, SP 800-76-2 table 8 column B
	FormatOwner uint16              `tlv:"87"`          // 0101: ISO/IEC JTC 1/SC 37
	FormatType  uint16              `tlv:"88"`          // 0005
	Parameters  *MatchingParameters `tlv:"B1,optional"`
}

// MatchingParameters are the biometric matching algorithm parameters of
// ISO/IEC 7816-11 table 14, as table 7 has them.
type MatchingParameters struct {
	Minutiae [2]byte `tlv:"81,optional"` // the least and most minutiae
	Order    byte    `tlv:"82,optional"` // the minutiae order, ISO/IEC 19794-2
}

// ParseBIT reads a BIT's value, such as one of piv.BiometricGroup's BITs.
func ParseBIT(value []byte) (*BIT, error) {
	var b BIT
	if err := tlv.Unmarshal(value, &b); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return &b, nil
}

// MarshalBinary writes the BIT's value.
func (b *BIT) MarshalBinary() ([]byte, error) { return tlv.Marshal(b) }

// CompactMinutiaLength is the length of a minutia in the compact on-card
// comparison format of ISO/IEC 19794-2:2011 clause 9, which SP 800-76-2
// §5.5.2 has VERIFY carry: 3N bytes for N minutiae, with no header.
const CompactMinutiaLength = 3
