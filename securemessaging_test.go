package piv_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"testing"
	"time"
	"uuid"

	"github.com/smartcard-go/iso7816"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
)

func trusting(root *x509.Certificate) piv.SecureMessagingOptions {
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return piv.SecureMessagingOptions{Verify: x509.VerifyOptions{Roots: roots}}
}

func secured(t *testing.T, card *pivtest.Card, root *x509.Certificate) *piv.SecureSession {
	t.Helper()
	s, err := selected(t, card).SecureMessaging(t.Context(), trusting(root))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSecureMessaging(t *testing.T) {
	for _, tc := range []struct {
		name         string
		alg          piv.Algorithm
		intermediate bool
	}{
		{"CS2", piv.CipherSuite2, false},
		{"CS7", piv.CipherSuite7, false},
		{"CS2 with an intermediate CVC", piv.CipherSuite2, true},
		{"CS7 with an intermediate CVC", piv.CipherSuite7, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := pivtest.NewCard()
			id := uuid.New()
			card.SetCHUID(piv.CHUID{CardUUID: id, Expiry: time.Now().AddDate(1, 0, 0)})
			cert := certificate(t, "a certificate long enough to come in pieces")
			card.SetCertificate(piv.SlotAuthentication, cert)
			root := card.SetUpSecureMessaging(tc.alg, tc.intermediate)

			s := secured(t, card, root)
			if s.CardUUID() != id {
				t.Errorf("SM-AUTH named the card %v, not %v", s.CardUUID(), id)
			}
			if s.CVC.Suite() != tc.alg || (s.Intermediate != nil) != tc.intermediate || len(s.Chains) == 0 {
				t.Errorf("suite %v, intermediate %v, %d chains", s.CVC.Suite(), s.Intermediate != nil, len(s.Chains))
			}
			// Under secure messaging: an answer in pieces, a PIN, and the
			// session going on across them.
			got, err := s.Certificate(t.Context(), piv.SlotAuthentication)
			if err != nil {
				t.Fatal(err)
			}
			if !got.Equal(cert) {
				t.Error("the certificate read under secure messaging is not the card's")
			}
			if err := s.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte("123456")); err != nil {
				t.Fatal(err)
			}
			if !card.Verified(piv.ApplicationPIN) {
				t.Error("the PIN verified under secure messaging is not verified")
			}
			if err := s.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte("654321")); !errors.Is(err, iso7816.ErrVerificationFailed) {
				t.Errorf("a wrong PIN: %v", err)
			}
			if s.Err() != nil || !card.SecureMessaging() {
				t.Errorf("an error the card protected ended the session: %v", s.Err())
			}
		})
	}
}

func TestSecureMessagingChecksTheSigner(t *testing.T) {
	card := pivtest.NewCard()
	card.SetUpSecureMessaging(piv.CipherSuite2, false)
	other := pivtest.NewCard().SetUpSecureMessaging(piv.CipherSuite2, false)

	c := selected(t, card)
	_, err := c.SecureMessaging(t.Context(), trusting(other))
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); !ok || !errors.Is(err, piv.ErrSecureMessaging) {
		t.Errorf("a signer under another root: %v, want ErrSecureMessaging and x509's UnknownAuthorityError", err)
	}
	s, err := c.SecureMessaging(t.Context(), piv.SecureMessagingOptions{SignerTrusted: true})
	if err != nil {
		t.Fatalf("a signer trusted: %v", err)
	}
	if s.Chains != nil {
		t.Error("a trusted signer's path was validated")
	}
}

func TestSecureMessagingChecksTheCVC(t *testing.T) {
	card := pivtest.NewCard()
	root := card.SetUpSecureMessaging(piv.CipherSuite2, false)
	signer, err := selected(t, card).Get[piv.SecureMessagingSigner](t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// Another card's key, under a CVC another signer made.
	stranger := pivtest.NewCard()
	stranger.SetUpSecureMessaging(piv.CipherSuite2, false)
	opts := trusting(root)
	opts.Signer = signer
	if _, err := selected(t, stranger).SecureMessaging(t.Context(), opts); !errors.Is(err, piv.ErrSecureMessaging) {
		t.Errorf("a CVC its signer did not sign: %v", err)
	}

	// An intermediate CVC that is none: what ParseCVC says of it stays in
	// the chain.
	bad := *signer
	bad.IntermediateCVC = []byte{0x01, 0x02, 0x03}
	opts.Signer = &bad
	_, err = selected(t, card).SecureMessaging(t.Context(), opts)
	if !errors.Is(err, piv.ErrSecureMessaging) || !errors.Is(err, piv.ErrCVC) {
		t.Errorf("a malformed intermediate CVC: %v, want ErrSecureMessaging and ErrCVC", err)
	}
}

func TestSecureMessagingNeedsASuite(t *testing.T) {
	if _, err := selected(t, pivtest.NewCard()).SecureMessaging(t.Context(), piv.SecureMessagingOptions{}); !errors.Is(err, piv.ErrSecureMessaging) {
		t.Errorf("a card without a cipher suite: %v", err)
	}
}

func TestGenerateTheSecureMessagingKey(t *testing.T) {
	card := pivtest.NewCard()
	root := card.SetUpSecureMessaging(piv.CipherSuite2, false)
	c := administered(t, card)
	pub, err := c.GenerateSecureMessagingKey(t.Context(), piv.CipherSuite7)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.SecureMessaging(t.Context(), piv.SecureMessagingOptions{SignerTrusted: true}); err == nil {
		t.Error("a key without its CVC established a session")
	}

	// The issuer vouches for the new key: a content signer on P-384 for CS7.
	signer, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ski := sha256.Sum256(must(signer.PublicKey.Bytes()))
	cvc, err := piv.NewCVC(&piv.CVC{IssuerID: [8]byte(ski[:8]), SubjectID: make([]byte, 16), PublicKey: pub, Role: piv.CVCRoleCard}, signer)
	if err != nil {
		t.Fatal(err)
	}
	card.SetSecureMessagingCVC(cvc)
	cert := certificate(t, "content signer")
	cert.PublicKey, cert.SubjectKeyId = &signer.PublicKey, ski[:]
	_ = root
	s, err := c.SecureMessaging(t.Context(), piv.SecureMessagingOptions{
		Suite: piv.CipherSuite7, Signer: &piv.SecureMessagingSigner{Certificate: cert}, SignerTrusted: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !s.CVC.PublicKey.Equal(pub) {
		t.Error("the session is not with the key generated")
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestCVCRoundTrip(t *testing.T) {
	signer := ecKey(t, elliptic.P256())
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	pub := must(key.PublicKey.ECDH())
	cvc, err := piv.NewCVC(&piv.CVC{IssuerID: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, SubjectID: bytes.Repeat([]byte{9}, 16), PublicKey: pub, Role: piv.CVCRoleCard}, signer)
	if err != nil {
		t.Fatal(err)
	}
	again, err := piv.ParseCVC(cvc.Raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := again.CheckSignatureFrom(&signer.PublicKey); err != nil {
		t.Error(err)
	}
	if err := again.CheckSignatureFrom(&ecKey(t, elliptic.P256()).PublicKey); !errors.Is(err, piv.ErrCVC) {
		t.Errorf("another key: %v", err)
	}
	// Table 19's order is the order: the subject before the issuer is not
	// a CVC.
	swapped := bytes.Clone(cvc.Raw)
	if i := bytes.Index(swapped, []byte{0x42, 0x08}); i > 0 {
		swapped[i] = 0x43
	}
	if _, err := piv.ParseCVC(swapped); !errors.Is(err, piv.ErrCVC) {
		t.Errorf("a CVC out of order: %v", err)
	}
	if _, err := piv.NewCVC(&piv.CVC{PublicKey: pub, Role: piv.CVCRoleRoot}, signer); !errors.Is(err, piv.ErrCVC) {
		t.Errorf("an intermediate CVC signed with ECDSA: %v", err)
	}
}

func TestTheVirtualContactInterface(t *testing.T) {
	card := pivtest.NewCard()
	root := card.SetUpSecureMessaging(piv.CipherSuite2, false)
	card.SetPairingCode("12345678", true)
	card.Set(piv.PrintedInformation{Name: "Test Card", Expiry: time.Now().AddDate(1, 0, 0)})
	card.SetContactless(true)
	ctx := t.Context()

	c := selected(t, card)
	if _, err := c.Get[piv.Discovery](ctx); err != nil {
		t.Fatalf("the Discovery Object, always contactless: %v", err)
	}
	if err := c.VerifyPIN(ctx, piv.ApplicationPIN, []byte("123456")); !errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
		t.Errorf("the PIN contactless, in the clear: %v", err)
	}
	if err := c.VerifyPIN(ctx, piv.PairingCodeReference, []byte("12345678")); !errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
		t.Errorf("the pairing code in the clear: %v", err)
	}

	s := secured(t, card, root)
	if err := s.VerifyPIN(ctx, piv.ApplicationPIN, []byte("123456")); !errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
		t.Errorf("the PIN under secure messaging, not paired: %v", err)
	}
	if err := s.VerifyPIN(ctx, piv.PairingCodeReference, []byte("87654321")); !errors.Is(err, iso7816.ErrAuthenticationFailed) {
		t.Errorf("a wrong pairing code: %v", err)
	}
	if err := s.VerifyPIN(ctx, piv.PairingCodeReference, []byte("1234567")); !errors.Is(err, piv.ErrReferenceData) {
		t.Errorf("a pairing code of 7 digits: %v", err)
	}
	if err := s.VerifyPIN(ctx, piv.PairingCodeReference, []byte("12345678")); err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyPIN(ctx, piv.ApplicationPIN, []byte("123456")); err != nil {
		t.Fatalf("the PIN over the VCI: %v", err)
	}
	p, err := s.Get[piv.PrintedInformation](ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "Test Card" {
		t.Errorf("printed information over the VCI: %+v", p)
	}
	if _, err := c.Get[piv.PrintedInformation](ctx); !errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
		t.Errorf("printed information contactless, in the clear: %v", err)
	}
}

func TestTheVCIWithoutAPairingCode(t *testing.T) {
	card := pivtest.NewCard()
	root := card.SetUpSecureMessaging(piv.CipherSuite7, true)
	card.SetPairingCode("12345678", false)
	card.SetContactless(true)
	s := secured(t, card, root)
	d, err := s.Discovery(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !d.VCI || !d.VCIWithoutPairingCode {
		t.Errorf("the Discovery Object: %+v", d)
	}
	if err := s.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte("123456")); err != nil {
		t.Errorf("the PIN under secure messaging, no pairing code needed: %v", err)
	}
}

func TestOnCardComparison(t *testing.T) {
	minutiae := bytes.Repeat([]byte{0x12, 0x34, 0x56}, 20)
	card := pivtest.NewCard()
	root := card.SetUpSecureMessaging(piv.CipherSuite2, false)
	card.SetFinger(piv.PrimaryFingerOCC, minutiae, 5, 12, 60)
	card.Set(piv.PrintedInformation{Name: "Test Card", Expiry: time.Now().AddDate(1, 0, 0)})
	ctx := t.Context()

	c := selected(t, card)
	if err := c.VerifyFinger(ctx, piv.PrimaryFingerOCC, minutiae[:10*3]); !errors.Is(err, piv.ErrReferenceData) {
		t.Errorf("fewer minutiae than the BIT takes: %v", err)
	}
	if err := c.VerifyFinger(ctx, piv.PrimaryFingerOCC, minutiae[:31]); !errors.Is(err, piv.ErrReferenceData) {
		t.Errorf("not 3 bytes a minutia: %v", err)
	}
	if err := c.VerifyFinger(ctx, piv.SecondaryFingerOCC, minutiae); !errors.Is(err, iso7816.ErrReferenceDataNotFound) {
		t.Errorf("a finger the card has no BIT for: %v", err)
	}
	wrong := bytes.Repeat([]byte{0x65, 0x43, 0x21}, 20)
	if err := c.VerifyFinger(ctx, piv.PrimaryFingerOCC, wrong); !errors.Is(err, iso7816.ErrVerificationFailed) {
		t.Errorf("another finger: %v", err)
	}
	if card.Retries(piv.PrimaryFingerOCC) != 4 {
		t.Errorf("%d retries left, not 4", card.Retries(piv.PrimaryFingerOCC))
	}
	if err := c.VerifyFinger(ctx, piv.PrimaryFingerOCC, minutiae); err != nil {
		t.Fatal(err)
	}
	// "PIN or OCC": the printed information, not the facial image.
	if _, err := c.Get[piv.PrintedInformation](ctx); err != nil {
		t.Errorf("printed information after OCC: %v", err)
	}

	card.SetContactless(true)
	if err := c.VerifyFinger(ctx, piv.PrimaryFingerOCC, minutiae); !errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
		t.Errorf("a finger contactless, in the clear: %v", err)
	}
	if err := secured(t, card, root).VerifyFinger(ctx, piv.PrimaryFingerOCC, minutiae); err != nil {
		t.Errorf("a finger contactless, under secure messaging: %v", err)
	}
	if err := c.VerifyPIN(ctx, piv.PrimaryFingerOCC, minutiae); err == nil {
		t.Error("Verify took a finger")
	}
}

func TestContactlessRefusesManagement(t *testing.T) {
	card := pivtest.NewCard()
	card.SetContactless(true)
	c := selected(t, card)
	if err := c.UnblockPIN(t.Context(), []byte("12345678"), []byte("123456")); !errors.Is(err, iso7816.ErrFunctionNotSupported) {
		t.Errorf("RESET RETRY COUNTER contactless: %v", err)
	}
	if err := c.AuthenticateAdministrator(t.Context(), piv.AES128, pivtest.DefaultAdministrationKey); err == nil {
		t.Error("the administrator authenticated contactless")
	}
}

func TestSecureMessagingAgainReplacesTheSession(t *testing.T) {
	card := pivtest.NewCard()
	root := card.SetUpSecureMessaging(piv.CipherSuite2, false)
	first := secured(t, card, root)
	second, err := first.SecureMessaging(t.Context(), trusting(root))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := second.Discovery(t.Context()); err != nil {
		t.Errorf("the new session: %v", err)
	}
	if _, err := first.Discovery(t.Context()); err == nil {
		t.Error("the old session goes on, its keys replaced")
	}
}

// transmitFunc is a Transmitter of a type Go cannot compare.
type transmitFunc func(context.Context, []byte) ([]byte, error)

func (f transmitFunc) Transmit(ctx context.Context, command []byte) ([]byte, error) {
	return f(ctx, command)
}

// A Transmitter need not be comparable: a func type is one.
func TestSecureMessagingOverAFuncTransmitter(t *testing.T) {
	card := pivtest.NewCard()
	root := card.SetUpSecureMessaging(piv.CipherSuite2, false)
	c, err := piv.Select(t.Context(), transmitFunc(card.Transmit))
	if err != nil {
		t.Fatal(err)
	}
	s, err := c.SecureMessaging(t.Context(), trusting(root))
	if err != nil {
		t.Fatal(err)
	}
	again, err := s.SecureMessaging(t.Context(), trusting(root))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := again.Discovery(t.Context()); err != nil {
		t.Errorf("the session: %v", err)
	}
}
