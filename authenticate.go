package piv

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"errors"

	"github.com/smartcard-go/piv/internal/wire"
)

// ErrCardNotAuthenticated is a card that failed SYM-CAK: its answer to the
// challenge was not the challenge encrypted with the symmetric card
// authentication key.
var ErrCardNotAuthenticated = errors.New("the card's answer to the challenge is not the card authentication key's")

// Authenticate authenticates the card as FIPS 201-3 §6.2.3 does with a key
// that has a certificate: PKI-AUTH with the PIV authentication key (9A), for
// which the cardholder's PIN is verified, and PKI-CAK with the card
// authentication key (9E), which needs none.
//
// It reads the slot's certificate and validates it with verify, whose Roots
// are the PKI's trust anchors and whose CertificatePolicies, KeyUsages and
// CurrentTime are the relying party's to set; then it has the card sign a
// random challenge and checks the signature with the certificate's public
// key, as SP 800-73-5 part 2 Appendix A.3 has it. It returns the certificate
// and its chains. Revocation is the caller's to check, with the chains.
func (c *Card) Authenticate(ctx context.Context, s Slot, verify x509.VerifyOptions) (cert *x509.Certificate, chains [][]*x509.Certificate, err error) {
	if s != SlotAuthentication && s != SlotCardAuthentication {
		return nil, nil, errorf("%w: authentication is with %v or %v, not %v", ErrNotForSlot, SlotAuthentication, SlotCardAuthentication, s)
	}
	if verify.Roots == nil {
		return nil, nil, errorf("authenticate with %v: no trust anchors (VerifyOptions.Roots) supplied", s)
	}
	cert, err = c.Certificate(ctx, s)
	if err != nil {
		return nil, nil, err
	}
	chains, err = cert.Verify(verify)
	if err != nil {
		return nil, nil, errorf("the certificate in %v: %w", s, err)
	}
	key, err := c.KeyFor(s, cert.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	// The card signs a random challenge, a digest of the hash's size; Sign
	// checks the signature against the certificate's key. A registered
	// algorithm signs it as a message.
	h := challengeHash(cert.PublicKey)
	challenge := make([]byte, h.Size())
	_, _ = rand.Read(challenge)
	opts := crypto.SignerOpts(h)
	if key.registered != nil {
		opts = crypto.Hash(0)
	}
	if _, err := key.Sign(ctx, challenge, opts); err != nil {
		return nil, nil, err
	}
	return cert, chains, nil
}

// challengeHash is the hash whose size a challenge takes for public: SHA-384
// for P-384, SHA-256 otherwise.
func challengeHash(public crypto.PublicKey) crypto.Hash {
	if pub, ok := public.(*ecdsa.PublicKey); ok && pub.Curve == elliptic.P384() {
		return crypto.SHA384
	}
	return crypto.SHA256
}

// AuthenticateSymmetric authenticates the card with the symmetric card
// authentication key (9E), FIPS 201-3's SYM-CAK, as SP 800-73-5 part 1
// Appendix B.1.3 figure 5 has it: the card encrypts a random challenge with
// the key, in GENERAL AUTHENTICATE's dynamic authentication template, and
// the answer is checked with key. It needs no PIN. alg is the key's,
// [TripleDES] or AES; key is the caller's to clear.
//
// FIPS 201-3 deprecates the symmetric card authentication key, and a future
// version may remove it. A card that has one has the asymmetric card
// authentication key too, in the same key reference, which
// [Card.Authenticate] uses with its certificate: prefer it.
//
// A card without a symmetric key of alg fails with [ErrIncorrectP1P2]; one
// whose answer is not the challenge encrypted with key, with
// [ErrCardNotAuthenticated].
func (c *Card) AuthenticateSymmetric(ctx context.Context, alg Algorithm, key []byte) error {
	block, err := symmetricCipher(alg, key)
	if err != nil {
		return err
	}
	challenge := make([]byte, block.BlockSize())
	_, _ = rand.Read(challenge)
	answer, err := c.generalAuthenticate(ctx, alg, byte(SlotCardAuthentication),
		wire.KeyTemplate{Challenge: challenge, Response: wire.Request})
	if err != nil {
		return errorf("authenticate the card with %v: %w", SlotCardAuthentication, err)
	}
	want := make([]byte, block.BlockSize())
	block.Encrypt(want, challenge)
	if subtle.ConstantTimeCompare(answer.Response, want) != 1 {
		return errorf("authenticate the card with %v: %w", SlotCardAuthentication, ErrCardNotAuthenticated)
	}
	return nil
}
