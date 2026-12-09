package piv

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"slices"
	"uuid"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv/internal/sm"
	"github.com/smartcard-go/piv/internal/wire"
)

// ErrSecureMessaging is key establishment that failed, SP 800-73-5 part 2
// §4.1: the card's answer is not as the protocol has it, its CVC or the
// certificates that vouch for it do not verify, or its key confirmation
// cryptogram is wrong. The card is not authenticated.
var ErrSecureMessaging = errors.New("secure messaging")

// ErrSessionEnded is a secure messaging session that has ended: the card
// answered with an error of secure messaging, or with an answer that does not
// verify, and the session keys are destroyed, part 2 §4.3. Establish a new
// session.
var ErrSessionEnded = sm.ErrSession

// SecureMessagingOptions are how [Card.SecureMessaging] establishes a
// session.
type SecureMessagingOptions struct {
	// Suite is the cipher suite, [CipherSuite2] or [CipherSuite7]. Zero takes
	// the one the card lists among its algorithms, CS7 where it lists both.
	Suite Algorithm

	// ClientID is IDsH, the client application's identifier: all zeros where
	// it has none, part 2 table 17.
	ClientID [8]byte

	// Signer is the Secure Messaging Certificate Signer that vouches for the
	// card's CVC. Nil reads it from the card.
	Signer *SecureMessagingSigner

	// Verify validates the content signing certificate's path, step H5: its
	// Roots and Intermediates, and its time, as [x509.Certificate.Verify]
	// takes them. Its KeyUsages, where nil, take any: the certificate's
	// id-PIV-content-signing is checked apart.
	Verify x509.VerifyOptions

	// SignerTrusted skips the validation of the content signing
	// certificate's path, where it was validated before or came from a
	// trusted source, as part 2 footnote 16 lets a client. The signatures on
	// the CVCs are checked still.
	SignerTrusted bool
}

// SecureSession is a card spoken to under secure messaging: each command its
// Card sends, GET DATA, VERIFY, CHANGE REFERENCE DATA and GENERAL
// AUTHENTICATE as part 2 §4.2 names them, goes encrypted and MACed, and its
// answer is checked and decrypted. It is also SM-AUTH, FIPS 201-3 §6.2.3.3:
// the card proved it holds the key its CVC vouches for, and the CVC names
// the card by its Card UUID.
type SecureSession struct {
	*Card

	// CVC is the card's secure messaging CVC, CICC, verified.
	CVC *CVC

	// Intermediate is the intermediate CVC that signed CVC, verified, or nil
	// where the content signing certificate's key signed it.
	Intermediate *CVC

	// Signer is the content signing certificate that vouches for the CVCs,
	// and Chains its paths to Verify's roots: none where SignerTrusted.
	Signer *x509.Certificate
	Chains [][]*x509.Certificate
}

// CardUUID is the card's Card UUID as its CVC names it, the identifier
// SM-AUTH authenticates.
func (s *SecureSession) CardUUID() uuid.UUID { return uuid.UUID(s.CVC.SubjectID) }

// Err is why the session ended, an error matching [ErrSessionEnded], or nil
// while it lasts.
func (s *SecureSession) Err() error {
	if err := s.session.Err(); err != nil {
		return errorf("%w", err)
	}
	return nil
}

// suite is the cipher suite to establish keys with.
func (c *Card) suite(want Algorithm) (*sm.Suite, error) {
	if want == 0 {
		switch {
		case slices.Contains(c.app.Algorithms, CipherSuite7):
			want = CipherSuite7
		case slices.Contains(c.app.Algorithms, CipherSuite2):
			want = CipherSuite2
		default:
			return nil, errorf("%w: the card lists neither cipher suite among its algorithms", ErrSecureMessaging)
		}
	}
	s, ok := sm.SuiteOf(byte(want))
	if !ok {
		return nil, errorf("%w: %v is not a cipher suite", ErrSecureMessaging, want)
	}
	return s, nil
}

// SecureMessaging establishes secure messaging with the card, SP 800-73-5
// part 2 §4.1: key establishment with the card's secure messaging key, 04,
// over GENERAL AUTHENTICATE, its CVC verified against the Secure Messaging
// Certificate Signer, the session keys derived and confirmed. The card is
// authenticated with it, SM-AUTH.
//
// The SecureSession's Card speaks to the card under secure messaging; c goes
// on speaking to it as it did. Keys are established in the clear, even from a
// SecureSession's Card, and the card's new keys replace its old. The card destroys the session keys when it
// is reset, when secure messaging fails, and when keys are established again.
func (c *Card) SecureMessaging(ctx context.Context, opts SecureMessagingOptions) (*SecureSession, error) { //nolint:gocritic // options, passed once
	if c.session != nil { // keys are established in the clear, and replace the session's
		c = &Card{ch: iso7816.NewChannel(c.raw), app: c.app, raw: c.raw}
	}
	suite, err := c.suite(opts.Suite)
	if err != nil {
		return nil, err
	}
	signer := opts.Signer
	if signer == nil {
		if signer, err = c.Get[SecureMessagingSigner](ctx); err != nil {
			return nil, errorf("%w: the Secure Messaging Certificate Signer: %w", ErrSecureMessaging, err)
		}
	}

	// H1 to H3: an ephemeral key, and the request.
	eph, err := suite.Curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	q := eph.PublicKey().Bytes() // 04 || X || Y
	x := &sm.Exchange{ClientID: opts.ClientID, Ephemeral: q[1:]}
	request := slices.Concat([]byte{x.ClientCB}, x.ClientID[:], q)
	answer, err := c.generalAuthenticate(ctx, Algorithm(suite.ID), wire.SecureMessagingKey,
		wire.AuthenticationTemplate{Challenge: request, Response: wire.Request})
	if err != nil {
		return nil, errorf("establish secure messaging: %w", err)
	}
	cvc, cryptogram, err := readAnswer(suite, answer.Response, x)
	if err != nil {
		return nil, err
	}

	// H5: the CVC, and what vouches for it.
	s := &SecureSession{CVC: cvc, Signer: signer.Certificate}
	if s.Intermediate, s.Chains, err = verifyCVC(signer, cvc, opts); err != nil {
		return nil, err
	}

	// H6 to H13.
	x.CardID = cvc.cardID()
	z, err := eph.ECDH(cvc.PublicKey)
	if err != nil {
		return nil, errorf("%w: %w", ErrSecureMessaging, err)
	}
	// H9: Go cannot zeroize eph; it is not used again, and is the collector's.
	keys := sm.DeriveKeys(suite, z, x)
	clear(z)
	defer keys.Clear()
	want, err := sm.Cryptogram(keys.Confirm, x)
	clear(keys.Confirm)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(want, cryptogram) != 1 {
		return nil, errorf("%w: the card's key confirmation cryptogram is wrong", ErrSecureMessaging)
	}
	session, err := sm.NewSession(c.raw, keys)
	if err != nil {
		return nil, err
	}
	s.Card = &Card{ch: iso7816.NewChannel(session, iso7816.WithExtendedLength()), app: c.app, raw: c.raw, session: session}
	return s, nil
}

// readAnswer reads the card's answer to key establishment, CBICC || NICC ||
// AuthCryptogramICC || CICC, into x, and checks CBICC, step H4: the card's
// CVC, and its cryptogram.
func readAnswer(suite *sm.Suite, b []byte, x *sm.Exchange) (cvc *CVC, cryptogram []byte, err error) {
	const cryptogramLength = 16
	if len(b) < 1+suite.Nonce+cryptogramLength {
		return nil, nil, errorf("%w: an answer of %d bytes", ErrSecureMessaging, len(b))
	}
	if b[0] != 0x00 {
		return nil, nil, errorf("%w: the card's control byte is %02X, not 00", ErrSecureMessaging, b[0])
	}
	x.CardCB = b[0]
	x.Nonce = bytes.Clone(b[1 : 1+suite.Nonce])
	cryptogram = bytes.Clone(b[1+suite.Nonce : 1+suite.Nonce+cryptogramLength])
	if cvc, err = ParseCVC(b[1+suite.Nonce+cryptogramLength:]); err != nil {
		return nil, nil, errorf("%w: %w", ErrSecureMessaging, err)
	}
	if cvc.Role != CVCRoleCard {
		return nil, nil, errorf("%w: the card's CVC has role %02X, not 00", ErrSecureMessaging, cvc.Role)
	}
	if cvc.PublicKey.Curve() != suite.Curve {
		return nil, nil, errorf("%w: the card's CVC has a key for %v, not %s's curve", ErrSecureMessaging, cvc.Suite(), suite.Name)
	}
	return cvc, cryptogram, nil
}

// verifyCVC checks the card's CVC against the signer, step H5: its signature,
// by the intermediate CVC's key where there is one, the intermediate CVC's
// by the content signing certificate's key, each issuer identification
// number its signer's, and the certificate's path.
func verifyCVC(s *SecureMessagingSigner, cvc *CVC, opts SecureMessagingOptions) (*CVC, [][]*x509.Certificate, error) { //nolint:gocritic // options, passed once
	if s == nil || s.Certificate == nil {
		return nil, nil, errorf("%w: no content signing certificate vouches for the card's CVC", ErrSecureMessaging)
	}
	issuer, err := IssuerID(s.Certificate.SubjectKeyId)
	if err != nil {
		return nil, nil, errorf("%w: the content signing certificate: %w", ErrSecureMessaging, err)
	}
	var intermediate *CVC
	signedBy := s.Certificate.PublicKey
	if len(s.IntermediateCVC) > 0 {
		if intermediate, err = ParseCVC(tlv.Append(nil, tagCVC, s.IntermediateCVC)); err != nil {
			return nil, nil, errorf("%w: the intermediate CVC: %w", ErrSecureMessaging, err)
		}
		switch {
		case intermediate.Role != CVCRoleRoot:
			return nil, nil, errorf("%w: the intermediate CVC has role %02X, not 12", ErrSecureMessaging, intermediate.Role)
		case intermediate.IssuerID != issuer:
			return nil, nil, errorf("%w: the intermediate CVC's issuer is %X, not the content signing certificate's %X", ErrSecureMessaging, intermediate.IssuerID, issuer)
		case !bytes.Equal(intermediate.SubjectID, IntermediateSubjectID(intermediate.PublicKey)):
			return nil, nil, errorf("%w: the intermediate CVC's subject identifier is not its key's", ErrSecureMessaging)
		}
		if err := intermediate.CheckSignatureFrom(s.Certificate.PublicKey); err != nil {
			return nil, nil, errorf("%w: the intermediate CVC: %w", ErrSecureMessaging, err)
		}
		issuer, signedBy = [8]byte(intermediate.SubjectID), intermediate.PublicKey
	}
	if cvc.IssuerID != issuer {
		return nil, nil, errorf("%w: the card's CVC names issuer %X, not its signer's %X", ErrSecureMessaging, cvc.IssuerID, issuer)
	}
	if err := cvc.CheckSignatureFrom(signedBy); err != nil {
		return nil, nil, errorf("%w: the card's CVC: %w", ErrSecureMessaging, err)
	}
	if opts.SignerTrusted {
		return intermediate, nil, nil
	}
	chains, err := verifyContentSigner(s.Certificate, opts.Verify)
	if err != nil {
		return nil, nil, errorf("%w: %w", ErrSecureMessaging, err)
	}
	return intermediate, chains, nil
}

// GenerateSecureMessagingKey generates the card's secure messaging key, 04,
// for cipher suite alg, [CipherSuite2] or [CipherSuite7], with GENERATE
// ASYMMETRIC KEY PAIR, part 2 §3.3.2, and returns its public key. The card
// wants the administrator authenticated. The CVC that vouches for the key
// is the issuer's to make, with [NewCVC], and to put on the card, which
// SP 800-73-5 leaves to the card's maker.
func (c *Card) GenerateSecureMessagingKey(ctx context.Context, alg Algorithm) (*ecdh.PublicKey, error) {
	suite, ok := sm.SuiteOf(byte(alg))
	if !ok {
		return nil, errorf("%w: %v is not a cipher suite", ErrUnsupportedKey, alg)
	}
	data, err := tlv.Marshal(wire.GenerateKeyPair{Template: wire.ControlReferenceTemplate{Mechanism: wire.AlgorithmID(alg)}})
	if err != nil {
		return nil, err
	}
	resp, err := c.ch.Send(ctx, iso7816.Command{INS: wire.INSGenerateKeyPair, P2: wire.SecureMessagingKey, Data: data, Ne: iso7816.MaxNe})
	if err != nil {
		return nil, errorf("generate the secure messaging key: %w", err)
	}
	var answer wire.PublicKey
	if err := tlv.Unmarshal(resp.Data, &answer); err != nil {
		return nil, errorf("generate the secure messaging key: the public key: %w", err)
	}
	pub, err := suite.Curve.NewPublicKey(answer.Template.Point)
	if err != nil {
		return nil, errorf("generate the secure messaging key: the public key: %w", err)
	}
	return pub, nil
}
