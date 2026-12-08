package piv_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/smartcard-go/piv"
)

// A PIV-I card's FASC-N: the all-nines identifier of an issuer that is not a
// federal agency, its card named by its card UUID.
const fascnPIVI = "D4E739DA739CED39CE739D836858210842108421C84210C3EB"

func TestParseFASCN(t *testing.T) {
	b, _ := hex.DecodeString(fascnPIVI)
	f, err := piv.ParseFASCN(b)
	if err != nil {
		t.Fatal(err)
	}
	want := piv.FASCN{
		AgencyCode: "9999", SystemCode: "9999", CredentialNumber: "999999",
		CredentialSeries: "0", CredentialIssue: "1", PersonIdentifier: "0000000000",
		OrgCategory: "3", OrgIdentifier: "0000", Association: "1",
	}
	if f != want {
		t.Errorf("ParseFASCN = %+v", f)
	}
	if f.Identifier() != "99999999999999" || f.OrganizationalCategory() != "commercial enterprise" || f.PersonAssociation() != "employee" {
		t.Errorf("%s, %s, %s", f.Identifier(), f.OrganizationalCategory(), f.PersonAssociation())
	}
	again, err := f.MarshalBinary()
	if err != nil || !bytes.Equal(again, b) {
		t.Errorf("MarshalBinary = %X, %v; want %X", again, err, b)
	}
}

func TestAFASCNThatIsNot(t *testing.T) {
	good, _ := hex.DecodeString(fascnPIVI)
	flip := func(bit int) []byte {
		b := bytes.Clone(good)
		b[bit/8] ^= 0x80 >> (bit % 8)
		return b
	}
	for name, b := range map[string][]byte{
		"24 bytes":           good[:24],
		"a parity error":     flip(7),              // a bit of the first agency digit
		"the LRC":            flip(199),            // the redundancy character's parity bit... and its value
		"two digits swapped": swapCharacters(good), // parity holds; the LRC does not
	} {
		if _, err := piv.ParseFASCN(b); !errors.Is(err, piv.ErrFASCN) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := (piv.FASCN{AgencyCode: "12"}).MarshalBinary(); !errors.Is(err, piv.ErrFASCN) {
		t.Errorf("a short field: %v", err)
	}
}

// swapCharacters replaces the second agency digit with a 5, keeping its
// parity right, so that only the LRC can tell.
func swapCharacters(b []byte) []byte {
	f, _ := piv.ParseFASCN(b)
	f.AgencyCode = "9599"
	out, _ := f.MarshalBinary()
	out[24] = b[24]
	out[23] = b[23]
	return out
}

func FuzzFASCN(f *testing.F) {
	b, _ := hex.DecodeString(fascnPIVI)
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		fascn, err := piv.ParseFASCN(b)
		if err != nil {
			return
		}
		again, err := fascn.MarshalBinary()
		if err != nil || !bytes.Equal(again, b) {
			t.Errorf("% X read as %s, written as % X, %v", b, fascn, again, err)
		}
	})
}
