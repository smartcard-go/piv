package piv

import (
	"context"
	"crypto"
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
	key, err := c.KeyFor(s, cert.PublicKey, o...)
	if err != nil {
		return nil, nil, err
	}
	// The key signs a random challenge, and Sign checks the signature against
	// the certificate's key: a digest of the hash's size where the algorithm
	// signs digests, SHA-384's for P-384, and else a message of 32 bytes.
	h := crypto.SHA256
	if a, ok := key.algorithm.(challengeHasher); ok {
		h = a.challengeHash()
	}
	switch key.algorithm.(type) {
	case KeySigner:
		challenge := make([]byte, h.Size())
		_, _ = rand.Read(challenge)
		_, err = key.Sign(ctx, challenge, h, o...)
	case KeyMessageSigner:
		challenge := make([]byte, 32)
		_, _ = rand.Read(challenge)
		_, err = key.SignMessage(ctx, challenge, crypto.Hash(0), o...)
	default:
		err = errorf("authenticate with %v: %v keys do not sign", s, key.algorithm.ID())
	}
	if err != nil {
		return nil, nil, err
	}
	return cert, chains, nil
}
