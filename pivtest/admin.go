package pivtest

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"fmt"
	"math/big"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/internal/wire"
)

// DefaultAdministrationKey is a new card's administration key, an AES-128
// key: 00 01 02 … 0F. SP 800-73 sets no default; this one is pivtest's.
var DefaultAdministrationKey = []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F}

// SetAdministrationKey sets the administration key, 9B: alg is 3DES or AES,
// and key the right length for it.
func (c *Card) SetAdministrationKey(alg piv.Algorithm, key []byte) {
	if _, err := blockCipher(alg, key); err != nil {
		panic(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.adminAlg, c.adminKey = alg, bytes.Clone(key)
}

// SetSymmetricCardAuthenticationKey gives the card a symmetric card
// authentication key, in 9E beside the asymmetric one: alg is 3DES or AES, and
// key the right length for it. FIPS 201-3 deprecates it.
func (c *Card) SetSymmetricCardAuthenticationKey(alg piv.Algorithm, key []byte) {
	if _, err := blockCipher(alg, key); err != nil {
		panic(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.symCAKAlg, c.symCAK = alg, bytes.Clone(key)
}

// authenticateCard answers SYM-CAK: GENERAL AUTHENTICATE for 9E with the
// symmetric key's algorithm, the challenge (81) encrypted in the response
// (82). It needs no PIN.
func (c *Card) authenticateCard(cmd iso7816.Command) []byte {
	block, err := blockCipher(c.symCAKAlg, c.symCAK)
	if err != nil {
		return status(iso7816.ErrConditionsNotSatisfied)
	}
	var req wire.Authentication[wire.AuthenticationTemplate]
	if err := tlv.Unmarshal(cmd.Data, &req); err != nil {
		return status(iso7816.ErrIncorrectData)
	}
	t := req.Template
	if len(t.Challenge) != block.BlockSize() || t.Response == nil || len(t.Response) != 0 {
		return status(iso7816.ErrIncorrectData)
	}
	out := make([]byte, block.BlockSize())
	block.Encrypt(out, t.Challenge)
	return c.answer(marshal(wire.Authentication[wire.AuthenticationTemplate]{Template: wire.AuthenticationTemplate{Response: out}}))
}

// Administrator reports whether the administrator is authenticated, as a test
// checks what the card was left with.
func (c *Card) Administrator() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.administrator
}

// Key is the private key in slot s, such as one GENERATE ASYMMETRIC KEY PAIR
// made, or nil.
func (c *Card) Key(s piv.Slot) crypto.Signer {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.keys[s]
}

func blockCipher(alg piv.Algorithm, key []byte) (cipher.Block, error) {
	switch {
	case alg == piv.TripleDES && len(key) == 24:
		return des.NewTripleDESCipher(key)
	case alg == piv.AES128 && len(key) == 16, alg == piv.AES192 && len(key) == 24, alg == piv.AES256 && len(key) == 32:
		return aes.NewCipher(key)
	}
	return nil, fmt.Errorf("pivtest: an administration key of %v and %d bytes", alg, len(key))
}

// authenticateAdministrator answers GENERAL AUTHENTICATE for the
// administration key, as SP 800-73-5 part 2 Appendix A.1 and A.2 have it: a
// request for a challenge (81 00) or a witness (80 00), then the encrypted
// challenge (82), or the decrypted witness (80) with a challenge (81) of the
// client's to encrypt.
func (c *Card) authenticateAdministrator(cmd iso7816.Command) []byte {
	if piv.Algorithm(cmd.P1) != c.adminAlg {
		return status(iso7816.ErrIncorrectP1P2)
	}
	block, err := blockCipher(c.adminAlg, c.adminKey)
	if err != nil {
		return status(iso7816.ErrConditionsNotSatisfied)
	}
	var req wire.Authentication[wire.AuthenticationTemplate]
	if err := tlv.Unmarshal(cmd.Data, &req); err != nil {
		return status(iso7816.ErrIncorrectData)
	}
	t := req.Template
	n := block.BlockSize()
	reply := func(t wire.AuthenticationTemplate) []byte {
		return c.answer(marshal(wire.Authentication[wire.AuthenticationTemplate]{Template: t}))
	}

	switch {
	case t.Witness != nil && len(t.Witness) == 0: // A.2: a witness, please
		c.adminWitness = random(n)
		encrypted := make([]byte, n)
		block.Encrypt(encrypted, c.adminWitness)
		return reply(wire.AuthenticationTemplate{Witness: encrypted})

	case t.Challenge != nil && len(t.Challenge) == 0: // A.1: a challenge, please
		c.adminChallenge = random(n)
		return reply(wire.AuthenticationTemplate{Challenge: bytes.Clone(c.adminChallenge)})

	case len(t.Witness) > 0: // A.2: the decrypted witness, and a challenge
		witness := c.adminWitness
		c.adminWitness = nil
		if witness == nil || subtle.ConstantTimeCompare(t.Witness, witness) != 1 {
			c.administrator = false
			return status(iso7816.ErrSecurityNotSatisfied)
		}
		if len(t.Challenge) != n || t.Response == nil || len(t.Response) != 0 {
			return status(iso7816.ErrIncorrectData)
		}
		c.administrator = true
		encrypted := make([]byte, n)
		block.Encrypt(encrypted, t.Challenge)
		return reply(wire.AuthenticationTemplate{Response: encrypted})

	case len(t.Response) > 0: // A.1: the encrypted challenge
		challenge := c.adminChallenge
		c.adminChallenge = nil
		want := make([]byte, n)
		if challenge != nil {
			block.Encrypt(want, challenge)
		}
		if challenge == nil || subtle.ConstantTimeCompare(t.Response, want) != 1 {
			c.administrator = false
			return status(iso7816.ErrSecurityNotSatisfied)
		}
		c.administrator = true
		return status(iso7816.StatusOK)
	}
	return status(iso7816.ErrIncorrectData)
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// writable reports whether PUT DATA may write object: one of SP 800-73-5
// part 1 table 3's.
// objectTag is the data object GET DATA's and PUT DATA's tag list (5C)
// names: a tag of 1 to 3 bytes.
func objectTag(b []byte) (tlv.Tag, bool) {
	if len(b) == 0 || len(b) > 3 {
		return 0, false
	}
	var object tlv.Tag
	for _, x := range b {
		object = object<<8 | tlv.Tag(x)
	}
	return object, true
}

func writable(object tlv.Tag) bool {
	switch object {
	case piv.ObjectCapability, piv.ObjectCHUID, piv.ObjectFingerprints, piv.ObjectSecurityObject,
		piv.ObjectFacialImage, piv.ObjectPrintedInformation, piv.ObjectDiscovery, piv.ObjectKeyHistory,
		piv.ObjectIrisImages, piv.ObjectBiometricGroup, piv.ObjectSecureMessagingSigner, piv.ObjectPairingCode:
		return true
	}
	for s := range piv.Slots() {
		if o, _ := s.CertificateObject(); o == object {
			return true
		}
	}
	return false
}

// SetObjectCapacity sets the most bytes of contents the card holds of any
// one data object, a certificate's included, as a card's memory bounds them:
// a YubiKey's are 3,052, where SP 800-73-5 sizes the Cardholder Facial
// Image's container at 12,704. PUT DATA of more is refused with
// iso7816.ErrNotEnoughMemory, 6A84. Zero, the default, sets no limit.
func (c *Card) SetObjectCapacity(n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.capacity = n
}

// putData answers PUT DATA, as SP 800-73-5 part 2 §3.3.1 has it.
func (c *Card) putData(cmd iso7816.Command) []byte {
	switch {
	case !c.selected:
		return status(iso7816.ErrINSNotSupported)
	case cmd.P1 != wire.GetDataP1 || cmd.P2 != wire.GetDataP2:
		return status(iso7816.ErrIncorrectP1P2)
	case !c.administrator:
		return status(iso7816.ErrSecurityNotSatisfied)
	}
	obj, _, err := tlv.Decode(cmd.Data)
	if err != nil {
		return status(iso7816.ErrIncorrectData)
	}
	object, value := obj.Tag, obj.Value
	if object != piv.ObjectDiscovery && object != piv.ObjectBiometricGroup {
		var put wire.PutData
		if err := tlv.Unmarshal(cmd.Data, &put); err != nil {
			return status(iso7816.ErrIncorrectData)
		}
		var ok bool
		if object, ok = objectTag(put.Tag); !ok {
			return status(iso7816.ErrIncorrectData)
		}
		value = put.Data
	}
	if !writable(object) {
		return status(iso7816.ErrIncorrectData)
	}
	if c.capacity > 0 && len(value) > c.capacity {
		return status(iso7816.ErrNotEnoughMemory)
	}
	c.setObject(object, append([]byte{}, value...))
	return status(iso7816.StatusOK)
}

// generateKeyPair answers GENERATE ASYMMETRIC KEY PAIR, as SP 800-73-5 part 2
// §3.3.2 has it, for the asymmetric keys.
func (c *Card) generateKeyPair(cmd iso7816.Command) []byte {
	switch {
	case !c.selected:
		return status(iso7816.ErrINSNotSupported)
	case !c.administrator:
		return status(iso7816.ErrSecurityNotSatisfied)
	}
	if cmd.P1 == 0 && cmd.P2 == wire.SecureMessagingKey {
		var req wire.GenerateKeyPair
		if err := tlv.Unmarshal(cmd.Data, &req); err != nil {
			return status(iso7816.ErrIncorrectData)
		}
		return c.generateSecureMessagingKey(req)
	}
	s := piv.Slot(cmd.P2)
	if cmd.P1 != 0 || (s != piv.SlotAuthentication && s != piv.SlotSignature && s != piv.SlotKeyManagement && s != piv.SlotCardAuthentication) {
		return status(iso7816.ErrIncorrectP1P2)
	}
	var req wire.GenerateKeyPair
	if err := tlv.Unmarshal(cmd.Data, &req); err != nil {
		return status(iso7816.ErrIncorrectData)
	}
	key, err := newKey(piv.Algorithm(req.Template.Mechanism))
	if err != nil {
		return status(iso7816.ErrIncorrectData)
	}
	public, err := publicTemplate(key)
	if err != nil {
		return status(iso7816.ErrConditionsNotSatisfied)
	}
	c.keys[s] = key
	return c.answer(marshal(wire.PublicKey{Template: public}))
}

// newKey is a new key of alg, an asymmetric one of SP 800-78-5's.
func newKey(alg piv.Algorithm) (crypto.Signer, error) {
	switch alg {
	case piv.RSA1024:
		return rsa.GenerateKey(rand.Reader, 1024)
	case piv.RSA2048:
		return rsa.GenerateKey(rand.Reader, 2048)
	case piv.RSA3072:
		return rsa.GenerateKey(rand.Reader, 3072)
	case piv.ECCP256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case piv.ECCP384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	default:
		return nil, fmt.Errorf("pivtest: %v is no asymmetric algorithm", alg)
	}
}

// publicTemplate is key's public key, as GENERATE ASYMMETRIC KEY PAIR answers
// with it.
func publicTemplate(key crypto.Signer) (wire.PublicKeyTemplate, error) {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return wire.PublicKeyTemplate{Modulus: k.N.Bytes(), Exponent: big.NewInt(int64(k.E)).Bytes()}, nil
	case *ecdsa.PrivateKey:
		point, err := k.PublicKey.Bytes()
		return wire.PublicKeyTemplate{Point: point}, err
	}
	return wire.PublicKeyTemplate{}, fmt.Errorf("pivtest: a %T", key)
}
