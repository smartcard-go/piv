package pivtest

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"slices"
	"time"
	"uuid"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/biometric"
	"github.com/smartcard-go/piv/internal/sm"
	"github.com/smartcard-go/piv/internal/wire"
)

// secureMessaging is the CLA bits of a command under secure messaging.
const secureMessaging = 0x0C

// alwaysContactless are the data objects GET DATA reads over the contactless
// interface without the virtual contact interface, SP 800-73-5 part 1 table 2.
var alwaysContactless = map[tlv.Tag]bool{
	piv.ObjectCHUID:                 true,
	0x5FC101:                        true, // the card authentication certificate
	piv.ObjectDiscovery:             true,
	piv.ObjectBiometricGroup:        true,
	piv.ObjectSecureMessagingSigner: true,
}

// SetSecureMessagingKey gives the card its secure messaging key, 04, and the
// CVC that vouches for it, CICC, and lists the key's cipher suite among its
// algorithms. Key establishment, SP 800-73-5 part 2 §4.1, then answers with
// it. A nil cvc leaves the card's as it was.
func (c *Card) SetSecureMessagingKey(key *ecdh.PrivateKey, cvc *piv.CVC) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.smKey = key
	if cvc != nil {
		c.smCVC = bytes.Clone(cvc.Raw)
	}
	c.listSuite()
}

// listSuite lists the secure messaging key's cipher suite, and no other,
// among the card's algorithms.
func (c *Card) listSuite() {
	algs := slices.DeleteFunc(slices.Clone(c.algorithms), func(a piv.Algorithm) bool {
		return a == piv.CipherSuite2 || a == piv.CipherSuite7
	})
	alg := piv.CipherSuite2
	if c.smKey.Curve() == ecdh.P384() {
		alg = piv.CipherSuite7
	}
	c.setAlgorithms(append(algs, alg))
}

// SetSecureMessagingCVC sets the CVC that vouches for the card's secure
// messaging key, as the issuer puts it on the card once GENERATE ASYMMETRIC
// KEY PAIR has made the key.
func (c *Card) SetSecureMessagingCVC(cvc *piv.CVC) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.smCVC = bytes.Clone(cvc.Raw)
}

// SetUpSecureMessaging gives the card a secure messaging key for cipher suite
// alg, [piv.CipherSuite2] or [piv.CipherSuite7], and a CVC for it signed by a
// content signing certificate, issued by a root it makes, which the Secure
// Messaging Certificate Signer then holds. With intermediate, the content
// signing certificate's key is RSA, and signs an intermediate CVC whose key
// signs the card's, as part 2 table 20 has it. The CVC names the card by
// the CHUID's Card UUID, where it has one. It returns the root, for a
// client's [x509.VerifyOptions].
func (c *Card) SetUpSecureMessaging(alg piv.Algorithm, intermediate bool) *x509.Certificate {
	curve, ecCurve := ecdh.P256(), elliptic.P256()
	if alg == piv.CipherSuite7 {
		curve, ecCurve = ecdh.P384(), elliptic.P384()
	}
	root, rootKey := newCA()
	var signerKey crypto.Signer
	if intermediate {
		signerKey = must(rsa.GenerateKey(rand.Reader, 2048))
	} else {
		signerKey = must(ecdsa.GenerateKey(ecCurve, rand.Reader))
	}
	cert := issue(root, rootKey, signerKey.Public())

	cardKey := must(curve.GenerateKey(rand.Reader))
	subject := c.cardUUID()
	issuerID := must(piv.IssuerID(cert.SubjectKeyId))
	var inter []byte
	var cvc *piv.CVC
	switch k := signerKey.(type) {
	case *rsa.PrivateKey:
		interKey := must(ecdsa.GenerateKey(ecCurve, rand.Reader))
		interPub := must(interKey.PublicKey.ECDH())
		i := must(piv.NewCVC(&piv.CVC{IssuerID: issuerID, SubjectID: piv.IntermediateSubjectID(interPub), PublicKey: interPub, Role: piv.CVCRoleRoot}, k))
		obj, _, _ := tlv.Decode(i.Raw)
		inter = obj.Value
		cvc = must(piv.NewCVC(&piv.CVC{IssuerID: [8]byte(i.SubjectID), SubjectID: subject[:], PublicKey: cardKey.PublicKey(), Role: piv.CVCRoleCard}, interKey))
	case *ecdsa.PrivateKey:
		cvc = must(piv.NewCVC(&piv.CVC{IssuerID: issuerID, SubjectID: subject[:], PublicKey: cardKey.PublicKey(), Role: piv.CVCRoleCard}, k))
	}
	c.SetSecureMessagingKey(cardKey, cvc)
	c.Set(piv.SecureMessagingSigner{Certificate: cert, IntermediateCVC: inter})
	return root
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// cardUUID is the CHUID's Card UUID, or a new one where the card has none.
func (c *Card) cardUUID() uuid.UUID {
	c.mu.Lock()
	value, ok := c.objects[piv.ObjectCHUID]
	c.mu.Unlock()
	if ok {
		if inner, _, err := tlv.Decode(value); err == nil {
			var ch piv.CHUID
			if ch.UnmarshalBinary(inner.Value) == nil {
				return ch.CardUUID
			}
		}
	}
	return uuid.New()
}

func newCA() (*x509.Certificate, *ecdsa.PrivateKey) {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pivtest secure messaging root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	return must(x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)))), key
}

func issue(root *x509.Certificate, rootKey *ecdsa.PrivateKey, pub any) *x509.Certificate {
	der := must(x509.MarshalPKIXPublicKey(pub))
	ski := sha1.Sum(der) // a subjectKeyIdentifier, RFC 5280 §4.2.1.2's method
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(2),
		Subject:            pkix.Name{CommonName: "pivtest content signer"},
		NotBefore:          time.Now().Add(-time.Hour),
		NotAfter:           time.Now().Add(24 * time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		SubjectKeyId:       ski[:],
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{piv.OIDContentSigning},
	}
	return must(x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, tmpl, root, pub, rootKey))))
}

// SetPairingCode gives the card a virtual contact interface, part 1 §5.5:
// the Discovery Object says it has one, and verifying code, the pairing code
// of 8 digits, under secure messaging opens it. The Pairing Code Reference
// Data Container holds the code too. With required false, the Discovery
// Object says the interface opens under secure messaging alone.
func (c *Card) SetPairingCode(code string, required bool) {
	c.mu.Lock()
	c.pairing = newSecret([]byte(code), 0)
	c.pairingNotRequired = !required
	c.mu.Unlock()
	c.Set(piv.PairingCode{Code: code})
	c.setDiscovery()
}

// SetFinger gives the card on-card comparison of a finger, ref,
// [piv.PrimaryFingerOCC] or [piv.SecondaryFingerOCC]: the minutiae VERIFY
// compares with, in the compact format, a retry counter, and a BIT taking
// least to most minutiae. The card matches simply: the minutiae presented
// must be those it holds.
func (c *Card) SetFinger(ref piv.Reference, minutiae []byte, retries int, least, most byte) {
	c.mu.Lock()
	if c.fingers == nil {
		c.fingers = make(map[piv.Reference]*finger)
	}
	c.fingers[ref] = &finger{secret: newSecret(bytes.Clone(minutiae), retries), least: least, most: most}
	group := piv.BiometricGroup{Fingers: byte(len(c.fingers))}
	for _, r := range []piv.Reference{piv.PrimaryFingerOCC, piv.SecondaryFingerOCC} {
		if f, ok := c.fingers[r]; ok {
			bit := biometric.BIT{Reference: byte(r), Header: biometric.BHT{
				Type: 0x08, FormatOwner: 0x0101, FormatType: 0x0005,
				Parameters: &biometric.MatchingParameters{Minutiae: [2]byte{f.least, f.most}},
			}}
			group.BITs = append(group.BITs, marshal(&bit))
		}
	}
	c.mu.Unlock()
	c.Set(group)
	c.setDiscovery()
}

// finger is the reference data of on-card comparison of a finger.
type finger struct {
	*secret

	least, most byte
}

// SetContactless has the card answer as over its contactless interface,
// SP 800-73-5 part 2 table 2 and part 1 tables 2, 4 and 5: no PUT DATA,
// GENERATE ASYMMETRIC KEY PAIR or RESET RETRY COUNTER; the pairing code and
// fingers verified under secure messaging; and the PIN, the keys PIN guards
// and all but five data objects only over the virtual contact interface.
func (c *Card) SetContactless(contactless bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.contactless = contactless
}

// vci reports whether the command being answered comes over the virtual
// contact interface, part 1 table 2 note 9.
func (c *Card) vci() bool {
	_, discovery := c.objects[piv.ObjectDiscovery]
	return c.secure && discovery && c.pairing != nil && (c.pairing.verified || c.pairingNotRequired)
}

// respondSecure answers a command under secure messaging, part 2 §4.2.
func (c *Card) respondSecure(cmd iso7816.Command) []byte {
	if c.session == nil {
		return status(iso7816.ErrSecurityNotSatisfied) // no session keys, §4.2.7
	}
	plain, st := c.session.Open(cmd)
	if st != iso7816.StatusOK {
		c.session = nil // §4.3
		return status(st)
	}
	switch plain.INS {
	case wire.INSGetData, wire.INSVerify, wire.INSChangeReference, wire.INSGeneralAuthenticate:
	default:
		c.session = nil
		return status(iso7816.ErrSecureMessagingUnsupported)
	}
	c.secure = true
	answer := c.dispatch(plain)
	c.secure = false
	data, sw := answer[:len(answer)-2], iso7816.Status(uint16(answer[len(answer)-2])<<8|uint16(answer[len(answer)-1]))
	if sw.SW1() == sw1MoreData { // the whole answer, sealed as one
		data, sw = append(bytes.Clone(data), c.pending...), iso7816.StatusOK
		c.pending = nil
	}
	return c.answer(c.session.Seal(data, sw))
}

// establish answers GENERAL AUTHENTICATE with the secure messaging key: key
// establishment, part 2 §4.1.2, steps C1 to C11.
func (c *Card) establish(cmd iso7816.Command) []byte {
	if c.smKey == nil || c.smCVC == nil {
		return status(iso7816.ErrReferenceDataNotFound)
	}
	suite, ok := sm.SuiteOf(cmd.P1)
	if !ok || suite.Curve != c.smKey.Curve() {
		return status(iso7816.ErrIncorrectP1P2)
	}
	var req wire.Authentication[wire.AuthenticationTemplate]
	if err := tlv.Unmarshal(cmd.Data, &req); err != nil || req.Template.Response == nil || len(req.Template.Response) != 0 {
		return status(iso7816.ErrIncorrectData)
	}
	in := req.Template.Challenge
	if len(in) < 1+8+1 {
		return status(iso7816.ErrIncorrectData)
	}
	cbh, q := in[0], in[9:]
	cbicc := cbh & 0xF0 // C2
	if cbicc != 0x00 {  // C3
		return status(iso7816.ErrIncorrectData)
	}
	qe, err := suite.Curve.NewPublicKey(q) // C4
	if err != nil {
		return status(iso7816.ErrIncorrectData)
	}
	z, err := c.smKey.ECDH(qe) // C5
	if err != nil {
		return status(iso7816.ErrIncorrectData)
	}
	nonce := make([]byte, suite.Nonce) // C6
	_, _ = rand.Read(nonce)
	h := sha256.Sum256(c.smCVC) // C1
	x := &sm.Exchange{ClientID: [8]byte(in[1:9]), Ephemeral: q[1:], CardID: [8]byte(h[:8]), Nonce: nonce, ClientCB: cbh, CardCB: cbicc}
	keys := sm.DeriveKeys(suite, z, x) // C7
	clear(z)                           // C8
	defer keys.Clear()
	cryptogram, err := sm.Cryptogram(keys.Confirm, x) // C9
	clear(keys.Confirm)                               // C10
	if err != nil {
		return status(iso7816.ErrIncorrectData)
	}
	if c.session, err = sm.NewCardSession(keys); err != nil {
		return status(iso7816.ErrIncorrectData)
	}
	out := slices.Concat([]byte{cbicc}, nonce, cryptogram, c.smCVC) // C11
	return c.answer(marshal(wire.Authentication[wire.AuthenticationTemplate]{Template: wire.AuthenticationTemplate{Response: out}}))
}

// generateSecureMessagingKey answers GENERATE ASYMMETRIC KEY PAIR for 04.
func (c *Card) generateSecureMessagingKey(req wire.GenerateKeyPair) []byte {
	suite, ok := sm.SuiteOf(byte(req.Template.Mechanism))
	if !ok {
		return status(iso7816.ErrIncorrectData)
	}
	key, err := suite.Curve.GenerateKey(rand.Reader)
	if err != nil {
		return status(iso7816.ErrIncorrectData)
	}
	c.smKey, c.smCVC, c.session = key, nil, nil
	c.listSuite()
	return c.answer(marshal(wire.PublicKey{Template: wire.PublicKeyTemplate{Point: key.PublicKey().Bytes()}}))
}

// SecureMessaging reports whether the card holds session keys, as a test
// checks that an error of secure messaging destroyed them.
func (c *Card) SecureMessaging() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.session != nil
}
