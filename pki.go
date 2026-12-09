package piv

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
)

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
func (c *Card) Authenticate(ctx context.Context, s Slot, verify x509.VerifyOptions, o ...Option) (cert *x509.Certificate, chains [][]*x509.Certificate, err error) {
	if s != SlotAuthentication && s != SlotCardAuthentication {
		return nil, nil, errorf("%w: authentication is with %v or %v, not %v", ErrNotForSlot, SlotAuthentication, SlotCardAuthentication, s)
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
	if _, err := key.Sign(ctx, challenge, opts, o...); err != nil {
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
