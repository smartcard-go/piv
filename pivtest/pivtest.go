// Package pivtest is a PIV card in memory, for testing code that reads a PIV
// application without a card.
//
//	card := pivtest.NewCard()
//	card.SetCertificate(piv.SlotAuthentication, cert)
//
//	c, err := piv.Select(ctx, card) // as an iso7816.Transmitter
//	v, err := piv.Do(ctx, card, fn) // as a piv.Transport
//
// or behind package pcsc's own fake, for code that finds the card through
// pcsc:
//
//	svc := pcsctest.Use(t)
//	svc.AddReader("Reader 0", &pcsctest.Card{Respond: card.Respond})
//
// It answers SELECT, GET DATA, GET RESPONSE, VERIFY, CHANGE REFERENCE DATA,
// RESET RETRY COUNTER and GENERAL AUTHENTICATE as SP 800-73-5 part 2 lays them
// out, with real keys, over ISO/IEC 7816-4: an answer of more than 256 bytes comes in
// 256-byte pieces with 61XX, and a chained command is put together before it
// is answered.
package pivtest

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/x509"
	"fmt"
	"slices"
	"sync"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/internal/sm"
	"github.com/smartcard-go/piv/internal/wire"
)

// aid is the PIV application's full AID, version 1.0.
var aid = append(slices.Clip(wire.AID), 0x01, 0x00)

// chaining is the CLA bit that says more of a command follows, ISO/IEC 7816-4
// §5.4.1.
const chaining = 0x10

// sw1MoreData is the SW1 of 61XX: XX more bytes wait for GET RESPONSE.
const sw1MoreData = 0x61

// maxPiece is the most an answer gives before 61XX says there is more.
const maxPiece = 256

var _ iso7816.Transmitter = (*Card)(nil)

// Card is a PIV card. It is safe for concurrent use.
type Card struct {
	tx chan struct{} // holds a token for the length of a Transact

	mu       sync.Mutex
	objects  map[tlv.Tag][]byte // each object as GET DATA answers it, wrapper included
	template []byte             // the application property template SELECT answers with
	selected bool
	pending  []byte // the rest of an answer, for GET RESPONSE
	chained  []byte // the data of a command chain so far
	capacity int    // the most bytes of contents an object holds; 0 for no limit

	pin, puk  *secret
	globalPIN *secret // nil where the card has no Global PIN

	keys map[piv.Slot]crypto.Signer // the private key in each slot that has one

	// The administration key, 9B, whether it is authenticated, and the
	// witness or challenge it last gave.
	adminAlg       piv.Algorithm
	adminKey       []byte
	symCAKAlg      piv.Algorithm // the symmetric card authentication key's, where the card has one
	symCAK         []byte
	administrator  bool
	adminWitness   []byte
	adminChallenge []byte

	// justVerified is a PIN verified by the command before this one, which a
	// key whose PIN is verified right before each use, 9C's, needs.
	justVerified, verifiedNow bool

	algorithms  []piv.Algorithm
	globalFirst bool

	// Secure messaging: the key, 04, its CVC, the session's keys, and
	// whether the command being answered came under secure messaging.
	smKey   *ecdh.PrivateKey
	smCVC   []byte
	session *sm.CardSession
	secure  bool

	// The virtual contact interface's pairing code, nil where the card has
	// none, and on-card comparison's fingers.
	pairing            *secret
	pairingNotRequired bool
	fingers            map[piv.Reference]*finger

	contactless bool

	// fresh reports that no transaction has begun since the card was made
	// or reset; freshTx, that the one under way is the first.
	fresh, freshTx bool
}

// secret is reference data: a PIN or the PUK, as the card command interface
// carries it, its retry counter and, for a PIN, its security status.
type secret struct {
	value    []byte
	retries  int
	reset    int
	verified bool
}

func newSecret(value []byte, retries int) *secret {
	return &secret{value: value, retries: retries, reset: retries}
}

// guarded are the data objects SP 800-73-5 part 1, table 2, releases only
// after the cardholder is verified: by a PIN alone (false), or by a PIN or a
// finger compared on the card (true).
var guarded = map[tlv.Tag]bool{
	piv.ObjectFingerprints:       false,
	piv.ObjectFacialImage:        false,
	piv.ObjectPrintedInformation: true,
	piv.ObjectIrisImages:         false,
	piv.ObjectPairingCode:        true,
}

// NewCard is a card with a PIV application of version 1.0 that lists no
// algorithms, whose Discovery Object names the application PIN alone, and that
// holds no CHUID and no certificates.
func NewCard() *Card {
	c := &Card{
		objects: make(map[tlv.Tag][]byte),
		keys:    make(map[piv.Slot]crypto.Signer),

		adminAlg: piv.AES128,
		adminKey: bytes.Clone(DefaultAdministrationKey),
		pin:      newSecret(padPIN("123456"), 3),
		puk:      newSecret([]byte("12345678"), 3),
		fresh:    true,
		tx:       make(chan struct{}, 1),
	}
	c.SetAlgorithms()
	c.setDiscovery()
	return c
}

// padPIN is a PIN as the card command interface carries it, padded to 8 bytes
// with FF.
func padPIN(pin string) []byte {
	b := []byte(pin)
	for len(b) < 8 {
		b = append(b, wire.PINPadding)
	}
	return b
}

// SetPIN sets the application PIN, its digits unpadded, and how many wrong
// tries block it. The defaults are 123456 and 3.
func (c *Card) SetPIN(pin string, retries int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pin = newSecret(padPIN(pin), retries)
}

// SetPUK sets the PUK, exactly 8 bytes, and how many wrong tries block it. The
// defaults are 12345678 and 3.
func (c *Card) SetPUK(puk []byte, retries int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.puk = newSecret(bytes.Clone(puk), retries)
}

// SetGlobalPIN gives the card a Global PIN, and says so in its Discovery
// Object: first, before the application PIN, if primary.
func (c *Card) SetGlobalPIN(pin string, retries int, primary bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.globalPIN = newSecret(padPIN(pin), retries)
	c.globalFirst = primary
	c.setDiscovery()
}

// setDiscovery writes the Discovery Object: the application PIN, the Global
// PIN where the card has one, and which comes first; on-card comparison where
// the card has fingers; the virtual contact interface where it has a pairing
// code, and whether it needs it.
func (c *Card) setDiscovery() {
	d := wire.Discovery{AID: aid, PINPolicy: [2]byte{wire.PolicyApplicationPIN, 0x00}}
	if c.globalPIN != nil {
		d.PINPolicy[0] |= wire.PolicyGlobalPIN
		d.PINPolicy[1] = wire.PolicyApplicationPINFirst
		if c.globalFirst {
			d.PINPolicy[1] = wire.PolicyGlobalPINFirst
		}
	}
	if len(c.fingers) > 0 {
		d.PINPolicy[0] |= wire.PolicyOCC
	}
	if c.pairing != nil {
		d.PINPolicy[0] |= wire.PolicyVCI
		if c.pairingNotRequired {
			d.PINPolicy[0] |= wire.PolicyNoPairingCode
		}
	}
	c.setObject(piv.ObjectDiscovery, marshal(d))
}

// Verified reports whether ref's security status is set, as a test checks
// what the card was left with.
func (c *Card) Verified(ref piv.Reference) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.secret(ref)
	return s != nil && s.verified
}

// Retries is how many tries ref has left.
func (c *Card) Retries(ref piv.Reference) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.secret(ref); s != nil {
		return s.retries
	}
	return 0
}

func (c *Card) secret(ref piv.Reference) *secret {
	switch ref {
	case piv.ApplicationPIN:
		return c.pin
	case piv.GlobalPIN:
		return c.globalPIN
	case piv.PUK:
		return c.puk
	case piv.PairingCodeReference:
		return c.pairing
	case piv.PrimaryFingerOCC, piv.SecondaryFingerOCC:
		if f, ok := c.fingers[ref]; ok {
			return f.secret
		}
	}
	return nil
}

// SetAlgorithms sets the algorithms the application lists in its cryptographic
// algorithms template, AC, when selected. With none, the template is left out,
// as SP 800-73-4 allows.
func (c *Card) SetAlgorithms(algs ...piv.Algorithm) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setAlgorithms(algs)
}

func (c *Card) setAlgorithms(algs []piv.Algorithm) {
	c.algorithms = slices.Clone(algs)
	t := wire.ApplicationTemplate{
		PIX:       aid[len(wire.RID):],
		Authority: &wire.CoexistentAuthority{AID: wire.RID},
	}
	if len(algs) > 0 {
		t.Algorithms = &wire.AlgorithmsTemplate{}
		for _, a := range algs {
			t.Algorithms.Algorithms = append(t.Algorithms.Algorithms, wire.AlgorithmID(a))
		}
	}
	c.template = marshal(wire.SelectAnswer{Template: t})
}

// SetObject sets a data object's value, which GET DATA answers wrapped in 53,
// or in its own tag for the Discovery Object, 7E, and the BIT Group Template,
// 7F61. A nil value removes the object.
func (c *Card) SetObject(object tlv.Tag, value []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if value == nil {
		delete(c.objects, object)
		return
	}
	c.setObject(object, value)
}

// setObject stores object's value, in its wrapper, an empty one included.
func (c *Card) setObject(object tlv.Tag, value []byte) {
	wrapper := tlv.Tag(wire.TagData)
	if object == piv.ObjectDiscovery || object == piv.ObjectBiometricGroup {
		wrapper = object
	}
	c.objects[object] = tlv.Append(nil, wrapper, value)
}

// SetCertificate puts cert in slot s, as a certificate object of SP 800-73-4.
func (c *Card) SetCertificate(s piv.Slot, cert *x509.Certificate) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setCertificate(s, cert.Raw, 0)
}

// SetCompressedCertificate puts cert in slot s compressed with gzip, with the
// CertInfo bit that says so set, as SP 800-73-4 allows for a certificate too
// large for the card.
func (c *Card) SetCompressedCertificate(s piv.Slot, cert *x509.Certificate) {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	_, _ = zw.Write(cert.Raw) // a bytes.Buffer does not fail
	_ = zw.Close()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setCertificate(s, b.Bytes(), wire.CertInfoCompressed)
}

func (c *Card) setCertificate(s piv.Slot, der []byte, info byte) {
	c.setObject(certificateObject(s), marshal(wire.Certificate{Certificate: der, CertInfo: info, ErrorDetection: wire.Request}))
}

// SetCHUID gives the card ch as its CHUID, laid out as SP 800-73-5 part 1
// table 10 has it: Set(ch).
func (c *Card) SetCHUID(ch piv.CHUID) { c.Set(ch) }

// Set gives the card v, any of package piv's data objects, as its
// MarshalBinary has it. It panics where v cannot be written.
func (c *Card) Set(v piv.DataObject) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.set(v)
}

func (c *Card) set(v piv.DataObject) {
	value, err := v.MarshalBinary()
	if err != nil {
		panic(fmt.Sprintf("pivtest: %v", err))
	}
	c.setObject(v.Tag(), value)
}

// certificateObject is the data object holding slot s's certificate.
func certificateObject(s piv.Slot) tlv.Tag {
	object, ok := s.CertificateObject()
	if !ok {
		panic(fmt.Sprintf("pivtest: slot %v holds no certificate", s))
	}
	return object
}

// must is v, where err is a test's setup failing, which panics.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// marshal is v's encoding, which a struct of package wire always has.
func marshal(v any) []byte {
	b, err := tlv.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// Transact runs fn with the card in one transaction, as a reader holds a
// card for one: no other Transact runs meanwhile, and one that waits for
// another stops waiting when ctx ends. It makes the card a
// piv.Transport, for piv.Do and piv.NewSigner.
func (c *Card) Transact(ctx context.Context, fn func(*Card) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select { // wait for any other transaction, as long as ctx lets
	case c.tx <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-c.tx }()
	c.mu.Lock()
	c.freshTx, c.fresh = c.fresh, false
	c.mu.Unlock()
	return fn(c)
}

// Fresh reports whether the transaction under way is the first since the
// card was made or [Card.Reset], as pcsc's Tx.Fresh does.
func (c *Card) Fresh() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.freshTx
}

// Reset resets the card, as another program or the reader may between
// transactions: no application is selected, no PIN, finger or pairing code
// is verified, the administrator is not authenticated, and a secure
// messaging session is over. What the card holds, and its retry counters,
// are kept. The next transaction is Fresh.
func (c *Card) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.selected, c.administrator = false, false
	c.pending, c.chained = nil, nil
	c.adminWitness, c.adminChallenge = nil, nil
	c.justVerified, c.verifiedNow = false, false
	c.session, c.secure = nil, false
	for _, s := range []*secret{c.pin, c.puk, c.globalPIN, c.pairing} {
		if s != nil {
			s.verified = false
		}
	}
	for _, f := range c.fingers {
		f.verified = false
	}
	c.fresh = true
}

// Transmit answers command, as a card would.
func (c *Card) Transmit(ctx context.Context, command []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return c.Respond(command)
}

// Respond answers command, as a card would. Its signature is that of
// pcsctest.Card's Respond.
func (c *Card) Respond(command []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cmd, err := iso7816.ParseCommand(command)
	if err != nil {
		return status(iso7816.ErrWrongLength), nil
	}
	if cmd.INS != wire.INSGetResponse {
		c.pending = nil
	}
	if cmd.CLA&chaining != 0 { // more of the command follows
		c.chained = append(c.chained, cmd.Data...)
		return status(iso7816.StatusOK), nil
	}
	if len(c.chained) > 0 {
		cmd.Data, c.chained = append(c.chained, cmd.Data...), nil
	}
	if cmd.CLA&secureMessaging == secureMessaging {
		return c.respondSecure(cmd), nil
	}
	return c.dispatch(cmd), nil
}

// dispatch answers a whole command, in the clear or opened from secure
// messaging.
func (c *Card) dispatch(cmd iso7816.Command) []byte {
	if c.contactless && !c.secure {
		switch cmd.INS {
		case wire.INSResetRetryCounter, wire.INSPutData, wire.INSGenerateKeyPair, wire.INSChangeReference:
			return status(iso7816.ErrFunctionNotSupported) // part 2 table 2
		}
	}
	if c.contactless && c.secure && !c.vci() && cmd.INS == wire.INSChangeReference {
		return status(iso7816.ErrSecurityNotSatisfied)
	}
	if cmd.INS != wire.INSGetResponse {
		c.justVerified, c.verifiedNow = c.verifiedNow, false
	}
	if cmd.INS != wire.INSGeneralAuthenticate && cmd.INS != wire.INSGetResponse {
		c.adminWitness, c.adminChallenge = nil, nil // a witness or challenge answers the next command only
	}
	switch cmd.INS {
	case wire.INSSelect:
		return c.selectApplication(cmd)
	case wire.INSGetResponse:
		return c.getResponse()
	case wire.INSGetData:
		return c.getData(cmd)
	case wire.INSVerify:
		return c.verify(cmd)
	case wire.INSChangeReference:
		return c.changeReferenceData(cmd)
	case wire.INSResetRetryCounter:
		return c.resetRetryCounter(cmd)
	case wire.INSPutData:
		return c.putData(cmd)
	case wire.INSGenerateKeyPair:
		return c.generateKeyPair(cmd)
	case wire.INSGeneralAuthenticate:
		return c.generalAuthenticate(cmd)
	}
	return status(iso7816.ErrINSNotSupported)
}

// selectApplication answers SELECT. An AID that is not PIV's, which this card
// supports no other application under, leaves PIV selected and its security
// status unchanged, as SP 800-73-5 part 2 §3.1.1 has it.
func (c *Card) selectApplication(cmd iso7816.Command) []byte {
	if cmd.P1 != wire.SelectByName || len(cmd.Data) < len(wire.RID) || !bytes.HasPrefix(aid, cmd.Data) {
		return status(iso7816.ErrFileNotFound)
	}
	c.selected = true
	c.administrator = false
	return c.answer(c.template)
}

func (c *Card) getData(cmd iso7816.Command) []byte {
	switch {
	case !c.selected:
		return status(iso7816.ErrINSNotSupported)
	case cmd.P1 != wire.GetDataP1 || cmd.P2 != wire.GetDataP2:
		return status(iso7816.ErrIncorrectP1P2)
	}
	var req wire.GetData
	if err := tlv.Unmarshal(cmd.Data, &req); err != nil {
		return status(iso7816.ErrIncorrectData)
	}
	object, ok := objectTag(req.Tag)
	if !ok {
		return status(iso7816.ErrIncorrectData)
	}
	answer, ok := c.objects[object]
	orOCC, isGuarded := guarded[object]
	switch {
	case !ok:
		return status(iso7816.ErrFileNotFound)
	case c.contactless && !alwaysContactless[object] && !c.vci():
		return status(iso7816.ErrSecurityNotSatisfied)
	case isGuarded && !c.pinVerified() && (!orOCC || !c.fingerVerified()):
		return status(iso7816.ErrSecurityNotSatisfied)
	}
	return c.answer(answer)
}

// cardholderVerified reports whether the cardholder is verified, as "PIN or
// OCC" asks: by a PIN or a finger compared on the card.
func (c *Card) cardholderVerified() bool {
	return c.pinVerified() || c.fingerVerified()
}

func (c *Card) pinVerified() bool {
	return c.pin.verified || (c.globalPIN != nil && c.globalPIN.verified)
}

func (c *Card) fingerVerified() bool {
	for _, f := range c.fingers {
		if f.verified {
			return true
		}
	}
	return false
}

// verify answers VERIFY, as SP 800-73-5 part 2 §3.2.1 has it.
func (c *Card) verify(cmd iso7816.Command) []byte {
	if !c.selected {
		return status(iso7816.ErrINSNotSupported)
	}
	if cmd.P1 != 0x00 && cmd.P1 != wire.VerifyResetStatus {
		return status(iso7816.ErrIncorrectP1P2)
	}
	ref := piv.Reference(cmd.P2)
	s := c.verifiable(ref)
	if s == nil {
		return status(iso7816.ErrReferenceDataNotFound)
	}
	if c.contactless {
		switch ref {
		case piv.ApplicationPIN, piv.GlobalPIN:
			if !c.vci() {
				return status(iso7816.ErrSecurityNotSatisfied)
			}
		default: // the pairing code and fingers, under secure messaging
			if !c.secure {
				return status(iso7816.ErrSecurityNotSatisfied)
			}
		}
	}
	switch {
	case cmd.P1 == wire.VerifyResetStatus && len(cmd.Data) == 0: // reset the security status
		s.verified = false
		return status(iso7816.StatusOK)
	case cmd.P1 == wire.VerifyResetStatus:
		return status(iso7816.ErrIncorrectP1P2)
	case len(cmd.Data) == 0: // the status, without a try
		if s.verified {
			return status(iso7816.StatusOK)
		}
		if ref == piv.PairingCodeReference { // it has no retry counter
			return status(iso7816.ErrAuthenticationFailed)
		}
		return status(iso7816.ErrVerificationFailed | iso7816.Status(s.retries))
	case ref == piv.PairingCodeReference:
		return c.comparePairingCode(cmd.Data)
	case s.retries == 0:
		return status(iso7816.ErrAuthenticationBlocked)
	case ref == piv.PrimaryFingerOCC || ref == piv.SecondaryFingerOCC:
		if f := c.fingers[ref]; len(cmd.Data)%3 != 0 || len(cmd.Data)/3 < int(f.least) || len(cmd.Data)/3 > int(f.most) {
			return status(iso7816.ErrIncorrectData)
		}
	case !wellFormedPIN(cmd.Data):
		return status(iso7816.ErrIncorrectData)
	}
	answer := c.compare(s, cmd.Data)
	c.verifiedNow = s.verified
	return answer
}

// verifiable is the reference VERIFY may name: the application PIN always;
// the Global PIN, the pairing code and fingers where the card has them.
func (c *Card) verifiable(ref piv.Reference) *secret {
	if ref == piv.PUK { // VERIFY does not take the PUK
		return nil
	}
	return c.secret(ref)
}

// comparePairingCode checks the pairing code, part 2 §3.2.1.3: 6300 where it
// does not match, with no counter to spend.
func (c *Card) comparePairingCode(code []byte) []byte {
	if len(code) != 8 {
		return status(iso7816.ErrIncorrectData)
	}
	c.pairing.verified = bytes.Equal(code, c.pairing.value)
	if !c.pairing.verified {
		return status(iso7816.ErrAuthenticationFailed)
	}
	return status(iso7816.StatusOK)
}

// compare checks presented against s's reference data. A match sets s's
// security status and resets its counter; a mismatch clears the status and
// costs a try.
func (*Card) compare(s *secret, presented []byte) []byte {
	if !bytes.Equal(presented, s.value) {
		s.retries--
		s.verified = false
		return status(iso7816.ErrVerificationFailed | iso7816.Status(s.retries))
	}
	s.retries = s.reset
	s.verified = true
	return status(iso7816.StatusOK)
}

// changeReferenceData answers CHANGE REFERENCE DATA, as SP 800-73-5 part 2
// §3.2.2 has it.
func (c *Card) changeReferenceData(cmd iso7816.Command) []byte {
	if !c.selected {
		return status(iso7816.ErrINSNotSupported)
	}
	ref := piv.Reference(cmd.P2)
	s := c.secret(ref)
	if cmd.P1 != 0x00 || s == nil {
		return status(iso7816.ErrReferenceDataNotFound)
	}
	if len(cmd.Data) != 16 {
		return status(iso7816.ErrIncorrectData)
	}
	current, next := cmd.Data[:8], cmd.Data[8:]
	wellFormed := wellFormedPIN
	if ref == piv.PUK {
		wellFormed = func([]byte) bool { return true } // any 8 bytes
	}
	switch {
	case s.retries == 0:
		return status(iso7816.ErrAuthenticationBlocked)
	case !wellFormed(current) || (bytes.Equal(current, s.value) && !wellFormed(next)):
		return status(iso7816.ErrIncorrectData) // no try is spent on a malformed value
	}
	answer := c.compare(s, current)
	if bytes.Equal(answer, status(iso7816.StatusOK)) {
		s.value = bytes.Clone(next)
	}
	return answer
}

// resetRetryCounter answers RESET RETRY COUNTER, as SP 800-73-5 part 2 §3.2.3
// has it: the PUK, then the new application PIN.
func (c *Card) resetRetryCounter(cmd iso7816.Command) []byte {
	if !c.selected {
		return status(iso7816.ErrINSNotSupported)
	}
	if cmd.P1 != 0x00 || piv.Reference(cmd.P2) != piv.ApplicationPIN {
		return status(iso7816.ErrReferenceDataNotFound)
	}
	if len(cmd.Data) != 16 {
		return status(iso7816.ErrIncorrectData)
	}
	puk, pin := cmd.Data[:8], cmd.Data[8:]
	switch {
	case c.puk.retries == 0:
		return status(iso7816.ErrAuthenticationBlocked)
	case !wellFormedPIN(pin):
		return status(iso7816.ErrIncorrectData)
	case !bytes.Equal(puk, c.puk.value):
		c.puk.retries--
		c.pin.verified = false
		return status(iso7816.ErrVerificationFailed | iso7816.Status(c.puk.retries))
	}
	c.puk.retries = c.puk.reset
	c.pin.value = bytes.Clone(pin)
	c.pin.retries = c.pin.reset // the PIN's security status is left as it was
	return status(iso7816.StatusOK)
}

// wellFormedPIN reports whether b is a PIN as SP 800-73-5 part 2 §2.4.3 has
// it: 8 bytes, 6 to 8 ASCII digits then FF padding to the end.
func wellFormedPIN(b []byte) bool {
	if len(b) != 8 {
		return false
	}
	n := bytes.IndexByte(b, wire.PINPadding)
	if n < 0 {
		n = 8
	}
	if n < 6 {
		return false
	}
	for _, d := range b[:n] {
		if d < '0' || d > '9' {
			return false
		}
	}
	for _, p := range b[n:] {
		if p != wire.PINPadding {
			return false
		}
	}
	return true
}

func (c *Card) getResponse() []byte {
	if len(c.pending) == 0 {
		return status(iso7816.ErrConditionsNotSatisfied)
	}
	data := c.pending
	c.pending = nil
	return c.answer(data)
}

// answer is data, or its first 256 bytes and a 61XX saying how much follows.
func (c *Card) answer(data []byte) []byte {
	if len(data) <= maxPiece {
		return append(bytes.Clone(data), status(iso7816.StatusOK)...)
	}
	c.pending = data[maxPiece:]
	more := byte(min(len(c.pending), maxPiece)) // 256 or more is 00
	return append(bytes.Clone(data[:maxPiece]), sw1MoreData, more)
}

func status(s iso7816.Status) []byte { return []byte{s.SW1(), s.SW2()} }
