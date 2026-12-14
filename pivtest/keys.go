package pivtest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"time"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/internal/wire"
)

// SetKey puts key, an *rsa.PrivateKey of 1024, 2048 or 3072 bits or an
// *ecdsa.PrivateKey on P-256 or P-384, in slot s; nil empties it. The card
// guards it as SP 800-73-5 part 1 does: 9E needs nothing, 9C a PIN verified by
// the command right before each use, and every other slot a verified PIN.
func (c *Card) SetKey(s piv.Slot, key crypto.Signer) {
	if key != nil {
		if _, err := algorithm(key); err != nil {
			panic(err)
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if key == nil {
		delete(c.keys, s)
		return
	}
	c.keys[s] = key
}

// GenerateKey puts a new key of alg in slot s, and a certificate for it,
// signed by the key itself, as a card's issuer would have put one there: the
// key and the certificate. It panics where alg is no asymmetric algorithm.
func (c *Card) GenerateKey(s piv.Slot, alg piv.Algorithm) (crypto.Signer, *x509.Certificate) {
	key := must(newKey(alg))
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pivtest " + s.String()},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
	}
	cert := must(x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key))))
	c.SetKey(s, key)
	c.SetCertificate(s, cert)
	return key, cert
}

func algorithm(key crypto.Signer) (piv.Algorithm, error) {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		switch k.N.BitLen() {
		case 1024:
			return piv.RSA1024, nil
		case 2048:
			return piv.RSA2048, nil
		case 3072:
			return piv.RSA3072, nil
		}
	case *ecdsa.PrivateKey:
		switch k.Curve {
		case elliptic.P256():
			return piv.ECCP256, nil
		case elliptic.P384():
			return piv.ECCP384, nil
		}
	}
	return 0, fmt.Errorf("pivtest: a key SP 800-78-5 does not list: %T", key)
}

// generalAuthenticate answers GENERAL AUTHENTICATE, as SP 800-73-5 part 2
// §3.2.4 has it, for the asymmetric keys: a challenge (81) the key signs or,
// for RSA, applies the private key to, or an exponentiation (85) it agrees a
// secret with; the result in a response (82).
func (c *Card) generalAuthenticate(cmd iso7816.Command) []byte {
	if !c.selected {
		return status(iso7816.ErrINSNotSupported)
	}
	switch {
	case cmd.P2 == wire.SecureMessagingKey:
		return c.establish(cmd)
	case c.contactless && cmd.P2 == wire.AdministrationKey:
		return status(iso7816.ErrSecurityNotSatisfied) // never over the contactless interface
	case cmd.P2 == wire.AdministrationKey:
		return c.authenticateAdministrator(cmd)
	case c.contactless && piv.Slot(cmd.P2) != piv.SlotCardAuthentication && !c.vci():
		return status(iso7816.ErrSecurityNotSatisfied)
	case piv.Slot(cmd.P2) == piv.SlotCardAuthentication && c.symCAK != nil && piv.Algorithm(cmd.P1) == c.symCAKAlg:
		return c.authenticateCard(cmd)
	}
	return c.useKey(cmd)
}

// useKey answers GENERAL AUTHENTICATE with the asymmetric key in the slot P2
// names: a challenge signed, or decrypted, or a point exponentiated.
func (c *Card) useKey(cmd iso7816.Command) []byte {
	s := piv.Slot(cmd.P2)
	key, ok := c.keys[s]
	if !ok {
		return status(iso7816.ErrIncorrectP1P2)
	}
	if alg, _ := algorithm(key); byte(alg) != cmd.P1 {
		return status(iso7816.ErrIncorrectP1P2)
	}
	var req wire.Authentication[wire.AuthenticationTemplate]
	if err := tlv.Unmarshal(cmd.Data, &req); err != nil {
		return status(iso7816.ErrIncorrectData)
	}
	t := req.Template
	if t.Response == nil || len(t.Response) != 0 { // the request for a response
		return status(iso7816.ErrIncorrectData)
	}
	switch {
	case s == piv.SlotCardAuthentication:
	case s == piv.SlotSignature && !c.justVerified:
		return status(iso7816.ErrSecurityNotSatisfied)
	case !c.cardholderVerified():
		return status(iso7816.ErrSecurityNotSatisfied)
	}

	var (
		out []byte
		err error
	)
	switch {
	case t.Challenge != nil:
		out, err = sign(key, t.Challenge)
	case t.Exponentiation != nil && (s == piv.SlotAuthentication || s == piv.SlotSignature || s == piv.SlotCardAuthentication):
		return status(iso7816.ErrIncorrectData) // no exponentiation on 9A, 9C or 9E
	case t.Exponentiation != nil:
		out, err = agree(key, t.Exponentiation)
	default:
		return status(iso7816.ErrIncorrectData)
	}
	if err != nil {
		return status(iso7816.ErrIncorrectData)
	}
	return c.answer(marshal(wire.Authentication[wire.AuthenticationTemplate]{Template: wire.AuthenticationTemplate{Response: out}}))
}

// sign is what the card makes of a challenge: an ECDSA signature of the
// digest, whose size must be the curve's, or RSA's private key applied to a
// block the modulus's size.
func sign(key crypto.Signer, challenge []byte) ([]byte, error) {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		if len(challenge) != (k.Curve.Params().BitSize+7)/8 {
			return nil, fmt.Errorf("a digest of %d bytes", len(challenge))
		}
		return ecdsa.SignASN1(rand.Reader, k, challenge)
	case *rsa.PrivateKey:
		m := new(big.Int).SetBytes(challenge)
		if len(challenge) != k.Size() || m.Cmp(k.N) >= 0 {
			return nil, fmt.Errorf("a block of %d bytes", len(challenge))
		}
		return new(big.Int).Exp(m, k.D, k.N).FillBytes(make([]byte, k.Size())), nil
	}
	return nil, fmt.Errorf("%T", key)
}

// agree is the ECC CDH primitive of the key and point, the peer's public key
// uncompressed: the shared secret's X coordinate.
func agree(key crypto.Signer, point []byte) ([]byte, error) {
	k, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("exponentiation with %T", key)
	}
	own, err := k.ECDH()
	if err != nil {
		return nil, err
	}
	peer, err := own.Curve().NewPublicKey(point)
	if err != nil {
		return nil, err
	}
	return own.ECDH(peer)
}
