// Package sm is PIV secure messaging, SP 800-73-5 part 2 §4: the cipher
// suites, the derivation of the session keys and of the key confirmation
// cryptogram, and the secure channel itself, from the client's side, Session,
// and from the card's, CardSession, for package pivtest.
package sm

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"slices"

	// The KDF's hashes, registered with crypto.
	_ "crypto/sha256"
	_ "crypto/sha512"

	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv/internal/cmac"
)

// Suite is a cipher suite of part 2 table 18.
type Suite struct {
	ID          byte // GENERAL AUTHENTICATE's P1: 27 or 2E
	Name        string
	Curve       ecdh.Curve
	CurveOID    asn1.ObjectIdentifier // the CVC's algorithm OID, table 19
	SignOID     asn1.ObjectIdentifier // the CVC's signature: ECDSA with Hash
	Hash        crypto.Hash           // the KDF's, and the CVC signature's
	KeyLength   int                   // of each session key: AES-128 or AES-256
	Nonce       int                   // NICC's length
	tag         byte                  // OtherInfo's suite byte, §4.1.6: 09 or 0D
	nonceLength byte                  // Nonce, as OtherInfo gives its length
}

// The two cipher suites.
var (
	CS2 = &Suite{
		ID: 0x27, Name: "cipher suite 2", Curve: ecdh.P256(),
		CurveOID: asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7},
		SignOID:  asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2},
		Hash:     crypto.SHA256, KeyLength: 16, Nonce: 16, tag: 0x09, nonceLength: 16,
	}
	CS7 = &Suite{
		ID: 0x2E, Name: "cipher suite 7", Curve: ecdh.P384(),
		CurveOID: asn1.ObjectIdentifier{1, 3, 132, 0, 34},
		SignOID:  asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3},
		Hash:     crypto.SHA384, KeyLength: 32, Nonce: 24, tag: 0x0D, nonceLength: 24,
	}
)

// SuiteOf is the suite of algorithm identifier id.
func SuiteOf(id byte) (*Suite, bool) {
	switch id {
	case CS2.ID:
		return CS2, true
	case CS7.ID:
		return CS7, true
	}
	return nil, false
}

// Keys are the key confirmation key and the session keys, SKCFRM || SKMAC ||
// SKENC || SKRMAC, as the KDF derives them, §4.1.6.
type Keys struct {
	Confirm, MAC, Enc, RMAC []byte
}

// Clear zeroizes the keys, as §4.3 has them destroyed.
func (k *Keys) Clear() {
	clear(k.Confirm)
	clear(k.MAC)
	clear(k.Enc)
	clear(k.RMAC)
}

// Exchange is what both sides of key establishment hold once the card has
// answered: the inputs of the KDF and of key confirmation besides Z.
type Exchange struct {
	ClientID  [8]byte // IDsH
	Ephemeral []byte  // QeH, as X || Y: the field elements, with no 04
	CardID    [8]byte // IDsICC: the leftmost 8 bytes of SHA-256 of CICC
	Nonce     []byte  // NICC
	ClientCB  byte    // CBH
	CardCB    byte    // CBICC
}

// DeriveKeys is the KDF of SP 800-56A §5.8.1 as part 2 §4.1.6 has it: the
// hash of a 32-bit counter, Z and OtherInfo, repeated until len bits, 512
// for CS2 and 1024 for CS7, are made, and cut into the four keys.
func DeriveKeys(s *Suite, z []byte, x *Exchange) Keys {
	// OtherInfo: the algorithm identifier, then each party's values, each
	// with its length.
	other := slices.Concat(
		[]byte{0x04, s.tag, s.tag, s.tag, s.tag},
		[]byte{0x08}, x.ClientID[:],
		[]byte{0x01, x.ClientCB},
		[]byte{0x10}, x.Ephemeral[:16], // T16(QeH)
		[]byte{0x08}, x.CardID[:],
		[]byte{s.nonceLength}, x.Nonce[:s.Nonce],
		[]byte{0x01, x.CardCB},
	)

	n := 4 * s.KeyLength
	var out []byte
	for counter := uint32(1); len(out) < n; counter++ {
		h := s.Hash.New()
		h.Write(binary.BigEndian.AppendUint32(nil, counter))
		h.Write(z)
		h.Write(other)
		out = h.Sum(out)
	}
	k := s.KeyLength
	return Keys{Confirm: out[:k], MAC: out[k : 2*k], Enc: out[2*k : 3*k], RMAC: out[3*k : 4*k]}
}

// Cryptogram is AuthCryptogramICC, §4.1.7: the CMAC under SKCFRM of
// "KC_1_V" || IDsICC || IDsH || QeH, all 128 bits of it.
func Cryptogram(confirm []byte, x *Exchange) ([]byte, error) {
	b, err := aes.NewCipher(confirm)
	if err != nil {
		return nil, err
	}
	msg := append([]byte("KC_1_V"), x.CardID[:]...)
	msg = append(msg, x.ClientID[:]...)
	msg = append(msg, x.Ephemeral...)
	return cmac.Sum(b, msg), nil
}

// ciphers are the session keys as block ciphers.
type ciphers struct {
	enc, mac, rmac cipher.Block
}

func newCiphers(k Keys) (ciphers, error) {
	var c ciphers
	var err error
	if c.enc, err = aes.NewCipher(k.Enc); err != nil {
		return c, err
	}
	if c.mac, err = aes.NewCipher(k.MAC); err != nil {
		return c, err
	}
	c.rmac, err = aes.NewCipher(k.RMAC)
	return c, err
}

// The secure messaging data objects, part 2 table 21.
const (
	tagEncrypted = 0x87 // the padding content indicator, then the encrypted data
	tagMAC       = 0x8E
	tagLe        = 0x97
	tagStatus    = 0x99

	paddingIndicator = 0x01 // the data is padded, §4.2.2
	paddingStart     = 0x80
	macLength        = 8 // the truncated MAC carried in 8E
	blockSize        = 16

	claSecure         = 0x0C // CLA with bits b3 and b4 set
	claSecureChaining = 0x1C
	responseCounter   = 0x80 // the counter's first byte for a response's IV
)

// counter is the encryption counter of §4.2.2.
type counter [blockSize]byte

// first is the counter's value once keys are established: 00 ... 01.
func first() counter {
	var c counter
	c[blockSize-1] = 1
	return c
}

func (c *counter) increment() {
	for i := blockSize - 1; i >= 0; i-- {
		c[i]++
		if c[i] != 0 {
			return
		}
	}
}

// iv is the IV for the counter's command or, with response, its answer: the
// counter, its first byte 80 for an answer, encrypted with SKENC.
func (c ciphers) iv(n counter, response bool) []byte {
	if response {
		n[0] = responseCounter
	}
	out := make([]byte, blockSize)
	c.enc.Encrypt(out, n[:])
	return out
}

// encrypt is data padded and encrypted, as the value of 87 holds it:
// the padding content indicator, then the ciphertext.
func (c ciphers) encrypt(data []byte, n counter, response bool) []byte {
	padded := append(append([]byte(nil), data...), paddingStart)
	for len(padded)%blockSize != 0 {
		padded = append(padded, 0)
	}
	out := make([]byte, 1+len(padded))
	out[0] = paddingIndicator
	cipher.NewCBCEncrypter(c.enc, c.iv(n, response)).CryptBlocks(out[1:], padded)
	clear(padded)
	return out
}

// decrypt is the plaintext of 87's value, its padding removed, or false.
func (c ciphers) decrypt(value []byte, n counter, response bool) ([]byte, bool) {
	if len(value) < 1+blockSize || value[0] != paddingIndicator || (len(value)-1)%blockSize != 0 {
		return nil, false
	}
	out := make([]byte, len(value)-1)
	cipher.NewCBCDecrypter(c.enc, c.iv(n, response)).CryptBlocks(out, value[1:])
	i := len(out) - 1
	for i >= 0 && out[i] == 0 {
		i--
	}
	if i < 0 || out[i] != paddingStart || len(out)-i > blockSize {
		clear(out)
		return nil, false
	}
	return out[:i], true
}

// commandHeader is the encoded header MACed for a command, §4.2.3: 0C INS P1
// P2, then 80 and eleven 00.
func commandHeader(ins, p1, p2 byte) []byte {
	h := make([]byte, blockSize)
	h[0], h[1], h[2], h[3], h[4] = claSecure, ins, p1, p2, paddingStart
	return h
}

// commandMAC is TC-MAC, §4.2.3: the CMAC under SKMAC of the MAC chaining
// value, the encoded header and the data objects, 87 and 97, of body.
func (c ciphers) commandMAC(mcv [blockSize]byte, ins, p1, p2 byte, body []byte) [blockSize]byte {
	msg := append(mcv[:], commandHeader(ins, p1, p2)...)
	return [blockSize]byte(cmac.Sum(c.mac, append(msg, body...)))
}

// responseMAC is TR-MAC, §4.2.5: the CMAC under SKRMAC of the MAC chaining
// value, the encoded data, 87, if any, and the encoded status word, 99.
func (c ciphers) responseMAC(mcv [blockSize]byte, enc, sw []byte) [blockSize]byte {
	msg := append(mcv[:], enc...)
	return [blockSize]byte(cmac.Sum(c.rmac, append(msg, sw...)))
}

// object is a secure messaging data object as it came, tag and length
// included for the MAC, and its value.
type object struct {
	raw, value []byte
}

// split is the secure messaging data objects of b, by tag: each at most once.
func split(b []byte) (map[tlv.Tag]object, error) {
	out := make(map[tlv.Tag]object)
	for rest := b; len(rest) > 0; {
		t, next, err := tlv.Decode(rest)
		if err != nil {
			return nil, err
		}
		if _, ok := out[t.Tag]; ok {
			return nil, fmt.Errorf("data object %v twice", t.Tag)
		}
		out[t.Tag] = object{raw: rest[:len(rest)-len(next)], value: t.Value}
		rest = next
	}
	return out, nil
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
