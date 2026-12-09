package piv_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
)

// counting is a card reached through a Transport that counts what it is
// asked: transactions, and the reads of the Discovery Object.
type counting struct {
	card         *pivtest.Card
	transactions atomic.Int32
	discovery    atomic.Int32
}

func (c *counting) Transact(ctx context.Context, fn func(*countingTx) error) error {
	return c.card.Transact(ctx, func(card *pivtest.Card) error {
		c.transactions.Add(1)
		return fn(&countingTx{card: card, discovery: &c.discovery})
	})
}

// countingTx is a transaction of counting's, fresh where the card's is.
type countingTx struct {
	card      *pivtest.Card
	discovery *atomic.Int32
}

func (t *countingTx) Fresh() bool { return t.card.Fresh() }

func (t *countingTx) Transmit(ctx context.Context, command []byte) ([]byte, error) {
	if len(command) > 7 && command[1] == piv.INSGetData && command[7] == 0x7E { // 5C 01 7E
		t.discovery.Add(1)
	}
	return t.card.Transmit(ctx, command)
}

// Do runs its work in one transaction, and returns what the work does: Go
// infers the transmitter from the Transport.
func TestDoRunsWorkInOneTransaction(t *testing.T) {
	ctx := t.Context()
	card := pivtest.NewCard()
	tr := &counting{card: card}
	public, err := piv.Do(ctx, tr, func(c *piv.Card) (crypto.PublicKey, error) {
		if err := c.AuthenticateAdministrator(ctx, piv.AES128, pivtest.DefaultAdministrationKey); err != nil {
			return nil, err
		}
		key, err := c.GenerateKey(ctx, piv.SlotSignature, piv.ECCP256)
		if err != nil {
			return nil, err
		}
		return key.Public(), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := public.(*ecdsa.PublicKey); !ok || tr.transactions.Load() != 1 {
		t.Errorf("Do = %T, in %d transactions", public, tr.transactions.Load())
	}
	// A pivtest.Card is a Transport itself.
	if _, err := piv.Do(ctx, card, func(*piv.Card) (struct{}, error) { return struct{}{}, nil }); err != nil {
		t.Errorf("Do on a pivtest.Card: %v", err)
	}
}

// transmitter is a Transport over one Transmitter, whose transactions are its
// caller's to keep.
type transmitter struct{ piv.Transmitter }

func (t transmitter) Transact(_ context.Context, fn func(piv.Transmitter) error) error {
	return fn(t.Transmitter)
}

func TestDoOnACardWithoutPIV(t *testing.T) {
	notPIV := transmitFunc(func(context.Context, []byte) ([]byte, error) { return []byte{0x6A, 0x82}, nil })
	_, err := piv.Do(t.Context(), transmitter{notPIV}, func(*piv.Card) (struct{}, error) {
		t.Error("fn ran")
		return struct{}{}, nil
	})
	if !errors.Is(err, piv.ErrNotFound) {
		t.Errorf("Do = %v, want ErrNotFound", err)
	}
}

// A Signer reaches the card only when it signs, a transaction each time; it
// remembers which PIN comes first until the card is reset.
func TestSignerSignsInATransactionOfItsOwn(t *testing.T) {
	card := pivtest.NewCard()
	card.SetPIN("123456", 3)
	priv, cert := card.GenerateKey(piv.SlotAuthentication, piv.ECCP256)
	tr := &counting{card: card}
	asked := 0
	s, err := piv.NewSigner(t.Context(), tr, piv.SlotAuthentication, nil, piv.WithPIN(pin(&asked)))
	if err != nil {
		t.Fatal(err)
	}
	if n := tr.transactions.Load(); n != 1 || !cert.PublicKey.(*ecdsa.PublicKey).Equal(s.Public()) {
		t.Fatalf("NewSigner took %d transactions, and has key %v", n, s.Public())
	}
	digest := sha256.Sum256([]byte("message"))
	for range 3 {
		sig, err := s.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		if !ecdsa.VerifyASN1(&priv.(*ecdsa.PrivateKey).PublicKey, digest[:], sig) {
			t.Fatal("the signature does not verify")
		}
	}
	if n, d := tr.transactions.Load(), tr.discovery.Load(); n != 4 || asked != 1 || d != 1 {
		t.Errorf("3 signatures took %d transactions in all, %d PINs and %d Discovery reads; want 4, 1, 1", n, asked, d)
	}

	card.Reset() // as another program may: the PIN is no longer verified
	if _, err := s.Sign(rand.Reader, digest[:], crypto.SHA256); err != nil {
		t.Fatal(err)
	}
	if d := tr.discovery.Load(); asked != 2 || d != 2 {
		t.Errorf("after a reset: %d PINs and %d Discovery reads; want 2, 2", asked, d)
	}
}

func TestSignerWithItsPublicKeyNeedsNoCardToBeMade(t *testing.T) {
	card := pivtest.NewCard()
	priv, _ := card.GenerateKey(piv.SlotCardAuthentication, piv.ECCP384)
	tr := &counting{card: card}
	s, err := piv.NewSigner(t.Context(), tr, piv.SlotCardAuthentication, priv.Public())
	if err != nil || tr.transactions.Load() != 0 {
		t.Fatalf("NewSigner = %v, in %d transactions", err, tr.transactions.Load())
	}
	// As crypto/x509 uses it: a certificate signed through the card.
	if c := issue(t, s.Public(), nil, s); c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) != nil {
		t.Error("the certificate's signature does not verify")
	}
	if _, err := crypto.SignMessage(s, rand.Reader, []byte("message"), crypto.SHA384); err != nil {
		t.Errorf("SignMessage: %v", err)
	}
}

// Goroutines share a Signer; their signatures take turns on the card.
func TestSignerIsSafeForConcurrentUse(t *testing.T) {
	card := pivtest.NewCard()
	card.SetPIN("123456", 3)
	priv, _ := card.GenerateKey(piv.SlotAuthentication, piv.ECCP256)
	s, err := piv.NewSigner(t.Context(), card, piv.SlotAuthentication, priv.Public(),
		piv.WithPIN(func(context.Context, piv.Reference) ([]byte, error) { return []byte("123456"), nil }))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			digest := sha256.Sum256([]byte("message"))
			if _, err := s.Sign(rand.Reader, digest[:], crypto.SHA256); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
}

// holdCard holds card in a transaction of its own until the test ends, as
// another program might.
func holdCard(t *testing.T, card *pivtest.Card) {
	t.Helper()
	held, release := make(chan struct{}), make(chan struct{})
	go func() {
		_ = card.Transact(context.Background(), func(*pivtest.Card) error {
			close(held)
			<-release
			return nil
		})
	}()
	<-held
	t.Cleanup(func() { close(release) })
}

// An operation's own context bounds it: one that waits for the card longer
// gives up.
func TestSignContextGivesUpWithItsContext(t *testing.T) {
	card := pivtest.NewCard()
	priv, _ := card.GenerateKey(piv.SlotCardAuthentication, piv.ECCP256)
	s, err := piv.NewSigner(t.Context(), card, piv.SlotCardAuthentication, priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	holdCard(t, card)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	digest := sha256.Sum256([]byte("message"))
	if _, err := s.SignContext(ctx, digest[:], crypto.SHA256); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("SignContext while another holds the card = %v, want DeadlineExceeded", err)
	}
}

// The context NewSigner takes bounds only its setup; Close stops an operation
// under way and fails every later one with ErrClosed.
func TestSignerCloseEndsIt(t *testing.T) {
	card := pivtest.NewCard()
	priv, _ := card.GenerateKey(piv.SlotCardAuthentication, piv.ECCP256)
	setup, cancelSetup := context.WithCancel(t.Context())
	s, err := piv.NewSigner(setup, card, piv.SlotCardAuthentication, priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	cancelSetup() // setup context ending does not end the Signer

	digest := sha256.Sum256([]byte("message"))
	if _, err := s.Sign(rand.Reader, digest[:], crypto.SHA256); err != nil {
		t.Fatalf("Sign after setup context canceled: %v", err)
	}

	// An already-canceled operation context fails before touching the transport.
	tr := &counting{card: card}
	sCount, err := piv.NewSigner(t.Context(), tr, piv.SlotCardAuthentication, priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := sCount.SignContext(canceled, digest[:], crypto.SHA256); !errors.Is(err, context.Canceled) {
		t.Errorf("SignContext with canceled ctx = %v, want Canceled", err)
	}
	if n := tr.transactions.Load(); n != 0 {
		t.Errorf("SignContext with canceled ctx ran %d transactions, want 0", n)
	}

	holdCard(t, card)
	done := make(chan error, 1)
	go func() {
		_, err := s.Sign(rand.Reader, digest[:], crypto.SHA256) // waits for the card
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, piv.ErrClosed) {
		t.Errorf("Sign under way when Close was called = %v, want ErrClosed", err)
	}
	if _, err := s.Sign(rand.Reader, digest[:], crypto.SHA256); !errors.Is(err, piv.ErrClosed) {
		t.Errorf("Sign after Close = %v, want ErrClosed", err)
	}
	if err := s.Close(); err != nil {
		t.Errorf("second Close = %v, want nil", err)
	}
}

// The PIN prompt is given the operation's context, to give up with it.
func TestThePINPromptHasTheOperationsContext(t *testing.T) {
	card := pivtest.NewCard()
	card.SetPIN("123456", 3)
	card.GenerateKey(piv.SlotAuthentication, piv.ECCP256)
	opCtx, stop := context.WithCancel(t.Context())
	prompt := piv.WithPIN(func(ctx context.Context, _ piv.Reference) ([]byte, error) {
		stop() // the operation is canceled while the cardholder is asked
		<-ctx.Done()
		return nil, ctx.Err()
	})
	s, err := piv.NewSigner(t.Context(), card, piv.SlotAuthentication, nil, prompt)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("message"))
	if _, err := s.SignContext(opCtx, digest[:], crypto.SHA256); !errors.Is(err, context.Canceled) {
		t.Errorf("SignContext whose prompt was canceled = %v, want Canceled", err)
	}
}

func TestSignerAndDecrypterKeepToTheirSlots(t *testing.T) {
	card := pivtest.NewCard()
	if _, err := piv.NewSigner(t.Context(), card, piv.SlotKeyManagement, nil); !errors.Is(err, piv.ErrNotForSlot) {
		t.Errorf("NewSigner of 9D = %v", err)
	}
	if _, err := piv.NewDecrypter(t.Context(), card, piv.SlotSignature, nil); !errors.Is(err, piv.ErrNotForSlot) {
		t.Errorf("NewDecrypter of 9C = %v", err)
	}
	if _, err := piv.NewSigner(t.Context(), card, piv.SlotAuthentication, nil); !errors.Is(err, piv.ErrNotFound) {
		t.Errorf("NewSigner of an empty slot = %v, want ErrNotFound", err)
	}
}

func TestDecrypter(t *testing.T) {
	card := pivtest.NewCard()
	card.SetPIN("123456", 3)
	asked := 0

	rsaPriv, _ := card.GenerateKey(piv.SlotKeyManagement, piv.RSA2048)
	d, err := piv.NewDecrypter(t.Context(), card, piv.SlotKeyManagement, nil, piv.WithPIN(pin(&asked)))
	if err != nil {
		t.Fatal(err)
	}
	pub := rsaPriv.Public().(*rsa.PublicKey)
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, []byte("a session key"), nil)
	if err != nil {
		t.Fatal(err)
	}
	var dec crypto.Decrypter = d
	if pt, err := dec.Decrypt(rand.Reader, ct, &rsa.OAEPOptions{Hash: crypto.SHA256}); err != nil || string(pt) != "a session key" {
		t.Errorf("Decrypt = %q, %v", pt, err)
	}

	retired, _ := piv.RetiredSlot(1)
	ecPriv, _ := card.GenerateKey(retired, piv.ECCP256)
	e, err := piv.NewDecrypter(t.Context(), card, retired, nil, piv.WithPIN(pin(&asked)))
	if err != nil {
		t.Fatal(err)
	}
	own, err := ecPriv.(*ecdsa.PrivateKey).ECDH()
	if err != nil {
		t.Fatal(err)
	}
	other, err := own.Curve().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	z, err := e.ECDH(t.Context(), other.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := other.ECDH(own.PublicKey()); string(z) != string(want) {
		t.Error("the shared secret is not the peer's")
	}
	if _, err := e.Decrypt(rand.Reader, ct, nil); err == nil {
		t.Error("an ECC key decrypted")
	}
}

// Over the contactless interface the PIN is refused but under secure
// messaging: a Signer given WithSecureMessaging establishes it in each
// transaction, and signs.
func TestASignerOverTheContactlessInterface(t *testing.T) {
	card := pivtest.NewCard()
	card.SetPIN("123456", 3)
	priv, _ := card.GenerateKey(piv.SlotAuthentication, piv.ECCP256)
	root := card.SetUpSecureMessaging(piv.CipherSuite7, false)
	card.SetPairingCode("12345678", false) // the interface opens under secure messaging alone
	card.SetContactless(true)
	ask := piv.WithPIN(func(context.Context, piv.Reference) ([]byte, error) { return []byte("123456"), nil })
	digest := sha256.Sum256([]byte("message"))

	plain, err := piv.NewSigner(t.Context(), card, piv.SlotAuthentication, priv.Public(), ask)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plain.Sign(rand.Reader, digest[:], crypto.SHA256); err == nil {
		t.Error("a key the PIN guards signed over the contactless interface, in the clear")
	}

	tr := &counting{card: card}
	s, err := piv.NewSigner(t.Context(), tr, piv.SlotAuthentication, nil, ask, piv.WithSecureMessaging(trusting(root)))
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		sig, err := s.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		if !ecdsa.VerifyASN1(&priv.(*ecdsa.PrivateKey).PublicKey, digest[:], sig) {
			t.Fatal("the signature does not verify")
		}
	}
	if !card.SecureMessaging() || tr.transactions.Load() != 3 {
		t.Errorf("secure messaging %v, %d transactions", card.SecureMessaging(), tr.transactions.Load())
	}
}

// layer is a secure channel of its own that protects nothing, but counts the
// commands it carries and the times it was set up.
type layer struct {
	piv.Transmitter

	instructions *[]byte
}

func (l layer) Transmit(ctx context.Context, command []byte) ([]byte, error) {
	*l.instructions = append(*l.instructions, command[1])
	return l.Transmitter.Transmit(ctx, command)
}

// WithSecureChannel sets a channel up after SELECT, in the clear, in each
// transaction, and every command after goes through it.
func TestWithSecureChannel(t *testing.T) {
	ctx := t.Context()
	card := pivtest.NewCard()
	var opened int
	var through []byte
	secure := piv.WithSecureChannel(func(_ context.Context, tx piv.Transmitter) (piv.Transmitter, error) {
		opened++
		return layer{tx, &through}, nil
	})
	for range 2 {
		if _, err := piv.Do(ctx, card, func(c *piv.Card) (*piv.Discovery, error) { return c.Discovery(ctx) }, secure); err != nil {
			t.Fatal(err)
		}
	}
	if opened != 2 || string(through) != string([]byte{piv.INSGetData, piv.INSGetData}) {
		t.Errorf("opened %d times; through the channel: % X, want GET DATA alone, twice", opened, through)
	}

	failing := piv.WithSecureChannel(func(context.Context, piv.Transmitter) (piv.Transmitter, error) {
		return nil, errors.New("no keys")
	})
	_, err := piv.Do(ctx, card, func(*piv.Card) (struct{}, error) {
		t.Error("fn ran without its secure channel")
		return struct{}{}, nil
	}, failing)
	if err == nil {
		t.Error("Do went on without the secure channel it was given")
	}
}

// One secure channel is set up: WithSecureChannel and WithSecureMessaging
// together are refused, rather than the one given last taking the other's
// place.
func TestTwoSecureChannelsAreRefused(t *testing.T) {
	card := pivtest.NewCard()
	open := piv.WithSecureChannel(func(_ context.Context, tx piv.Transmitter) (piv.Transmitter, error) { return tx, nil })
	sm := piv.WithSecureMessaging(nil)
	_, err := piv.Do(t.Context(), card, func(*piv.Card) (struct{}, error) {
		t.Error("fn ran")
		return struct{}{}, nil
	}, open, sm)
	if err == nil {
		t.Error("Do with two secure channels ran")
	}
	if _, err := piv.NewSigner(t.Context(), card, piv.SlotAuthentication, nil, sm, open); err == nil {
		t.Error("NewSigner with two secure channels made a key")
	}
}
