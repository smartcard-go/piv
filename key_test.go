package piv_test

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/iso7816test"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
)

// rsaKeys are made once: RSA's are slow to make.
var rsaKeys = sync.OnceValue(func() map[int]*rsa.PrivateKey {
	keys := make(map[int]*rsa.PrivateKey)
	for _, bits := range []int{1024, 2048, 3072} {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			panic(err)
		}
		keys[bits] = k
	}
	return keys
})

func ecKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// pin is a PINPrompt that gives the default PIN and counts how often it was
// asked for.
func pin(asked *int) piv.PINPrompt {
	return func(context.Context, piv.Reference) ([]byte, error) {
		*asked++
		return []byte("123456"), nil
	}
}

// keyIn puts priv in slot s of a new card and returns the card and the key as
// the card's client sees it, its Card given prompt where there is one.
func keyIn(t *testing.T, s piv.Slot, priv crypto.Signer, prompt ...piv.PINPrompt) (*pivtest.Card, *piv.Key) {
	t.Helper()
	card := pivtest.NewCard()
	card.SetKey(s, priv)
	c := selected(t, card)
	if len(prompt) > 0 {
		c.SetPINPrompt(prompt[0])
	}
	key, err := c.KeyFor(s, priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	return card, key
}

func digest(h crypto.Hash, msg string) []byte {
	hh := h.New()
	hh.Write([]byte(msg))
	return hh.Sum(nil)
}

func TestECDSASignatures(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384()} {
		for _, h := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512} {
			t.Run(fmt.Sprintf("%s/%v", curve.Params().Name, h), func(t *testing.T) {
				priv := ecKey(t, curve)
				_, key := keyIn(t, piv.SlotCardAuthentication, priv)
				d := digest(h, "message")
				sig, err := key.Sign(t.Context(), d, h)
				if err != nil {
					t.Fatal(err)
				}
				if !ecdsa.VerifyASN1(&priv.PublicKey, d, sig) {
					t.Error("the signature does not verify")
				}
			})
		}
	}
}

func TestRSASignatures(t *testing.T) {
	for bits, priv := range rsaKeys() {
		for _, h := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512, crypto.SHA3_256} {
			t.Run(fmt.Sprintf("%d/%v/PKCS1v15", bits, h), func(t *testing.T) {
				_, key := keyIn(t, piv.SlotCardAuthentication, priv)
				d := digest(h, "message")
				sig, err := key.Sign(t.Context(), d, h)
				if err != nil {
					t.Fatal(err)
				}
				if err := rsa.VerifyPKCS1v15(&priv.PublicKey, h, d, sig); err != nil {
					t.Error(err)
				}
			})
			for _, salt := range []int{rsa.PSSSaltLengthAuto, rsa.PSSSaltLengthEqualsHash, 0x10} {
				t.Run(fmt.Sprintf("%d/%v/PSS-%d", bits, h, salt), func(t *testing.T) {
					_, key := keyIn(t, piv.SlotCardAuthentication, priv)
					d := digest(h, "message")
					opts := &rsa.PSSOptions{Hash: h, SaltLength: salt}
					sig, err := key.Sign(t.Context(), d, opts)
					if bits == 1024 && h == crypto.SHA512 && salt != 0x10 {
						// 64 + 64 + 2 bytes do not fit in 128.
						if err == nil {
							t.Error("a 1024-bit key took SHA-512 with a 64-byte salt")
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					want := salt
					if salt <= 0 {
						want = h.Size()
					}
					if err := rsa.VerifyPSS(&priv.PublicKey, h, d, sig, &rsa.PSSOptions{SaltLength: want}); err != nil {
						t.Error(err)
					}
				})
			}
		}
	}
}

func TestPKCS1v15WithoutAHashSignsTheDigestAsItIs(t *testing.T) {
	priv := rsaKeys()[2048]
	_, key := keyIn(t, piv.SlotCardAuthentication, priv)
	raw := []byte("a TLS 1.1 MD5+SHA-1 concatenation, say")
	sig, err := key.Sign(t.Context(), raw, crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	if err := rsa.VerifyPKCS1v15(&priv.PublicKey, 0, raw, sig); err != nil {
		t.Error(err)
	}
}

// FIPS 186-5 §5.4: a PSS salt is no longer than the hash.
func TestAPSSSaltLongerThanTheHashIsRefused(t *testing.T) {
	_, key := keyIn(t, piv.SlotCardAuthentication, rsaKeys()[2048])
	if _, err := key.Sign(t.Context(), digest(crypto.SHA256, "m"), &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: 33}); err == nil {
		t.Error("a 33-byte salt with SHA-256 was taken")
	}
}

func TestSignRefusesWhatIsNotADigest(t *testing.T) {
	_, key := keyIn(t, piv.SlotCardAuthentication, ecKey(t, elliptic.P256()))
	if _, err := key.Sign(t.Context(), []byte("short"), crypto.SHA256); err == nil {
		t.Error("5 bytes were signed as SHA-256")
	}
	if _, err := key.Sign(t.Context(), digest(crypto.SHA256, "m"), nil); err == nil {
		t.Error("nil options were taken")
	}
	if _, err := key.Sign(t.Context(), digest(crypto.SHA256, "m"), &rsa.PSSOptions{Hash: crypto.SHA256}); err == nil {
		t.Error("PSS with an ECC key")
	}
}

// SP 800-73-5 part 2 Appendix A.4.2, byte for byte: 7C { 82 00 81 L { hash } }.
func TestTheECDSACommandIsAppendixA42s(t *testing.T) {
	priv := ecKey(t, elliptic.P256())
	d := digest(crypto.SHA256, "message")
	sig, err := ecdsa.SignASN1(rand.Reader, priv, d)
	if err != nil {
		t.Fatal(err)
	}
	response := append([]byte{0x7C, byte(2 + len(sig)), 0x82, byte(len(sig))}, sig...)
	card := iso7816test.NewReplay(
		iso7816test.Exchange{Command: "00 A4 04 00 09 A0 00 00 03 08 00 00 10 00 00", Response: "61 11 4F 06 00 00 10 00 01 00 79 07 4F 05 A0 00 00 03 08 90 00"},
		iso7816test.Exchange{Command: fmt.Sprintf("00 87 11 9E 26 7C 24 82 00 81 20 %X 00", d), Response: fmt.Sprintf("%X 90 00", response)},
	)
	c, err := piv.Select(t.Context(), card)
	if err != nil {
		t.Fatal(err)
	}
	key, err := c.KeyFor(piv.SlotCardAuthentication, &priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := key.Sign(t.Context(), d, crypto.SHA256); err != nil {
		t.Fatal(err)
	}
	if err := card.Done(); err != nil {
		t.Error(err)
	}
}

func TestAKeyThatIsNotTheCertificatesFailsToSign(t *testing.T) {
	card := pivtest.NewCard()
	card.SetKey(piv.SlotCardAuthentication, ecKey(t, elliptic.P256()))
	key, err := selected(t, card).KeyFor(piv.SlotCardAuthentication, &ecKey(t, elliptic.P256()).PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := key.Sign(t.Context(), digest(crypto.SHA256, "m"), crypto.SHA256); err == nil {
		t.Error("a signature by another key was returned")
	}
}

func TestKeyTakesThePublicKeyFromTheCertificate(t *testing.T) {
	priv := ecKey(t, elliptic.P384())
	card := pivtest.NewCard()
	card.SetKey(piv.SlotAuthentication, priv)
	card.SetCertificate(piv.SlotAuthentication, issue(t, priv.Public(), nil, nil))
	key, err := selected(t, card).Key(t.Context(), piv.SlotAuthentication)
	if err != nil {
		t.Fatal(err)
	}
	if key.Algorithm() != piv.ECCP384 || !priv.PublicKey.Equal(key.Public()) {
		t.Errorf("Key = %v, %v", key.Algorithm(), key.Public())
	}
	if _, err := selected(t, card).Key(t.Context(), piv.SlotSignature); !errors.Is(err, iso7816.ErrFileNotFound) {
		t.Errorf("Key of a slot without a certificate = %v", err)
	}
}

// A key of no algorithm SP 800-78-5 lists, nor registered, is refused. An
// Ed25519 key is not one: the tests register Ed25519 as a card maker would.
func TestKeyForRefusesAKeySP80078DoesNotList(t *testing.T) {
	c := selected(t, pivtest.NewCard())
	pub, _ := ecdh.X25519().GenerateKey(rand.Reader)
	for _, public := range []crypto.PublicKey{pub.PublicKey(), &ecKey(t, elliptic.P224()).PublicKey} {
		if _, err := c.KeyFor(piv.SlotAuthentication, public); !errors.Is(err, piv.ErrUnsupportedKey) {
			t.Errorf("KeyFor(%T) = %v", public, err)
		}
	}
}

// 9A and 9D want the PIN once; 9C right before every signature; 9E never.
func TestThePINIsAskedForOnlyWhenTheCardWantsIt(t *testing.T) {
	d := digest(crypto.SHA256, "m")
	for _, tc := range []struct {
		slot piv.Slot
		want int // times asked over two signatures
	}{
		{piv.SlotAuthentication, 1},
		{piv.SlotSignature, 2},
		{piv.SlotCardAuthentication, 0},
	} {
		t.Run(tc.slot.String(), func(t *testing.T) {
			asked := 0
			_, key := keyIn(t, tc.slot, ecKey(t, elliptic.P256()), pin(&asked))
			for range 2 {
				if _, err := key.Sign(t.Context(), d, crypto.SHA256); err != nil {
					t.Fatal(err)
				}
			}
			if asked != tc.want {
				t.Errorf("asked %d times, want %d", asked, tc.want)
			}
		})
	}
}

func TestWithoutThePINTheCardRefuses(t *testing.T) {
	_, key := keyIn(t, piv.SlotSignature, ecKey(t, elliptic.P256()))
	if _, err := key.Sign(t.Context(), digest(crypto.SHA256, "m"), crypto.SHA256); !errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
		t.Errorf("Sign = %v, want ErrSecurityNotSatisfied", err)
	}
}

func TestAWrongPINFromTheCallbackIsTheVerifyError(t *testing.T) {
	wrong := func(context.Context, piv.Reference) ([]byte, error) { return []byte("000000"), nil }
	_, key := keyIn(t, piv.SlotSignature, ecKey(t, elliptic.P256()), wrong)
	if _, err := key.Sign(t.Context(), digest(crypto.SHA256, "m"), crypto.SHA256); !errors.Is(err, iso7816.ErrVerificationFailed) {
		t.Errorf("Sign = %v, want ErrVerificationFailed", err)
	}
}

func TestTheCallbackIsAskedForThePrimaryPIN(t *testing.T) {
	var got piv.Reference = 0xFF
	prompt := func(_ context.Context, ref piv.Reference) ([]byte, error) { got = ref; return []byte("112233"), nil }
	card, key := keyIn(t, piv.SlotSignature, ecKey(t, elliptic.P256()), prompt)
	card.SetGlobalPIN("112233", 3, true)
	if _, err := key.Sign(t.Context(), digest(crypto.SHA256, "m"), crypto.SHA256); err != nil {
		t.Fatal(err)
	}
	if got != piv.GlobalPIN {
		t.Errorf("asked for %v", got)
	}
}

var (
	_ crypto.MessageSigner = (*piv.Key)(nil).Signer(context.Background())
	_ crypto.Decrypter     = (*piv.Key)(nil).Decrypter(context.Background())
)

func TestSignerIsACryptoSigner(t *testing.T) {
	priv := ecKey(t, elliptic.P256())
	asked := 0
	_, key := keyIn(t, piv.SlotAuthentication, priv, pin(&asked))
	s := key.Signer(t.Context())
	cert := issue(t, s.Public(), nil, s)
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		t.Errorf("the self-signed certificate: %v", err)
	}
}

// A message is hashed before the card signs it, as crypto.SignMessage has a
// MessageSigner do.
func TestSignAMessage(t *testing.T) {
	priv := ecKey(t, elliptic.P256())
	asked := 0
	_, key := keyIn(t, piv.SlotAuthentication, priv, pin(&asked))
	message := []byte("a message, not its digest")
	sig, err := crypto.SignMessage(key.Signer(t.Context()), rand.Reader, message, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(message)
	if !ecdsa.VerifyASN1(&priv.PublicKey, digest[:], sig) {
		t.Error("the signature does not verify over the message's digest")
	}
	if _, err := key.SignMessage(t.Context(), message, crypto.Hash(0)); err == nil {
		t.Error("SignMessage with no hash signed")
	}
}

func TestDecryptPKCS1v15(t *testing.T) {
	for bits, priv := range rsaKeys() {
		t.Run(strconv.Itoa(bits), func(t *testing.T) {
			asked := 0
			_, key := keyIn(t, piv.SlotKeyManagement, priv, pin(&asked))
			ct, err := rsa.EncryptPKCS1v15(rand.Reader, &priv.PublicKey, []byte("a session key"))
			if err != nil {
				t.Fatal(err)
			}
			pt, err := key.Decrypt(t.Context(), ct, nil)
			if err != nil || string(pt) != "a session key" {
				t.Errorf("Decrypt = %q, %v", pt, err)
			}
		})
	}
}

func TestDecryptOAEP(t *testing.T) {
	priv := rsaKeys()[2048]
	retired, _ := piv.RetiredSlot(20)
	asked := 0
	_, key := keyIn(t, retired, priv, pin(&asked))
	for _, opts := range []*rsa.OAEPOptions{
		{Hash: crypto.SHA256},
		{Hash: crypto.SHA256, Label: []byte("label")},
		{Hash: crypto.SHA512, MGFHash: crypto.SHA256},
	} {
		mgf := opts.MGFHash
		if mgf == 0 {
			mgf = opts.Hash
		}
		ct, err := rsa.EncryptOAEPWithOptions(rand.Reader, &priv.PublicKey, []byte("secret"), opts)
		if err != nil {
			t.Fatal(err)
		}
		pt, err := key.Decrypt(t.Context(), ct, opts)
		if err != nil || string(pt) != "secret" {
			t.Errorf("%v/%v: Decrypt = %q, %v", opts.Hash, mgf, pt, err)
		}
		if _, err := key.Decrypt(t.Context(), ct, &rsa.OAEPOptions{Hash: opts.Hash, MGFHash: opts.MGFHash, Label: []byte("other")}); !errors.Is(err, rsa.ErrDecryption) {
			t.Errorf("another label: %v", err)
		}
	}
}

func TestADecrypterIsACryptoDecrypter(t *testing.T) {
	priv := rsaKeys()[3072]
	asked := 0
	_, key := keyIn(t, piv.SlotKeyManagement, priv, pin(&asked))
	d := key.Decrypter(t.Context())
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &priv.PublicKey, []byte("secret"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := d.Decrypt(nil, ct, &rsa.OAEPOptions{Hash: crypto.SHA256}); err != nil || string(pt) != "secret" {
		t.Errorf("Decrypt = %q, %v", pt, err)
	}
}

// badlyPadded is msg encrypted with OAEP, which PKCS #1 v1.5 does not
// unpad. An OAEP encoding starts 00, as v1.5's does, and one in about 256
// has 02 next and, by chance, unpads: those are drawn again.
func badlyPadded(t *testing.T, priv *rsa.PrivateKey, msg []byte) []byte {
	t.Helper()
	for {
		ct, err := rsa.EncryptOAEP(sha512.New(), rand.Reader, &priv.PublicKey, msg, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rsa.DecryptPKCS1v15(nil, priv, ct); err != nil {
			return ct
		}
	}
}

// Bleichenbacher: a bad padding is a random key, not an error.
func TestASessionKeyIsRandomWhereThePaddingIsBad(t *testing.T) {
	priv := rsaKeys()[2048]
	asked := 0
	_, key := keyIn(t, piv.SlotKeyManagement, priv, pin(&asked))
	sessionKey := []byte("0123456789abcdef")
	ct, err := rsa.EncryptPKCS1v15(rand.Reader, &priv.PublicKey, sessionKey)
	if err != nil {
		t.Fatal(err)
	}
	opts := &rsa.PKCS1v15DecryptOptions{SessionKeyLen: 16}
	if got, err := key.Decrypt(t.Context(), ct, opts); err != nil || string(got) != string(sessionKey) {
		t.Errorf("a good ciphertext: %q, %v", got, err)
	}
	bad := badlyPadded(t, priv, sessionKey)
	got, err := key.Decrypt(t.Context(), bad, opts)
	if err != nil || len(got) != 16 || string(got) == string(sessionKey) {
		t.Errorf("a bad padding: %q, %v; want 16 random bytes", got, err)
	}
	if _, err := key.Decrypt(t.Context(), bad, nil); !errors.Is(err, rsa.ErrDecryption) {
		t.Errorf("without a session key length: %v, want rsa.ErrDecryption", err)
	}
	wrongLength, err := rsa.EncryptPKCS1v15(rand.Reader, &priv.PublicKey, sessionKey[:15])
	if err != nil {
		t.Fatal(err)
	}
	if got, err := key.Decrypt(t.Context(), wrongLength, opts); err != nil || string(got) == string(sessionKey[:15]) || len(got) != 16 {
		t.Errorf("a key of the wrong length: %q, %v", got, err)
	}
}

func TestECDH(t *testing.T) {
	for _, tc := range []struct {
		curve elliptic.Curve
		ecdh  ecdh.Curve
	}{{elliptic.P256(), ecdh.P256()}, {elliptic.P384(), ecdh.P384()}} {
		t.Run(tc.curve.Params().Name, func(t *testing.T) {
			priv := ecKey(t, tc.curve)
			asked := 0
			_, key := keyIn(t, piv.SlotKeyManagement, priv, pin(&asked))
			peer, err := tc.ecdh.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			z, err := key.ECDH(t.Context(), peer.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			own, err := priv.PublicKey.ECDH()
			if err != nil {
				t.Fatal(err)
			}
			want, err := peer.ECDH(own)
			if err != nil {
				t.Fatal(err)
			}
			if string(z) != string(want) {
				t.Errorf("Z = %X, want %X", z, want)
			}
		})
	}
}

// pivtest's GenerateKey puts a key and its certificate in a slot: Key reads
// the one off the other, and the key agrees as the certificate says.
func TestGeneratedKeyIsTheCertificates(t *testing.T) {
	retired, _ := piv.RetiredSlot(5)
	for _, alg := range []piv.Algorithm{piv.ECCP256, piv.ECCP384} {
		card := pivtest.NewCard()
		priv, cert := card.GenerateKey(retired, alg)
		if !cert.PublicKey.(*ecdsa.PublicKey).Equal(priv.Public()) || cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
			t.Fatalf("%v: the certificate is not the key's, signed by it", alg)
		}
		asked := 0
		c := selected(t, card)
		c.SetPINPrompt(pin(&asked))
		key, err := c.Key(t.Context(), retired)
		if err != nil {
			t.Fatal(err)
		}
		own, err := priv.(*ecdsa.PrivateKey).ECDH()
		if err != nil {
			t.Fatal(err)
		}
		z, err := key.ECDH(t.Context(), own.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		if want, _ := own.ECDH(own.PublicKey()); string(z) != string(want) {
			t.Errorf("%v: Z = %X, want %X", alg, z, want)
		}
	}
}

func TestECDHWithAPeerOnAnotherCurve(t *testing.T) {
	_, key := keyIn(t, piv.SlotKeyManagement, ecKey(t, elliptic.P256()))
	peer, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := key.ECDH(t.Context(), peer.PublicKey()); err == nil {
		t.Error("a P-384 peer was taken for a P-256 key")
	}
}

// §3.2.4: signing is 9A's, 9C's and 9E's; key establishment 9D's and the
// retired keys'. Exponentiation is not allowed on 9A, 9C and 9E.
func TestEachSlotDoesWhatTheSpecGivesIt(t *testing.T) {
	ec, rs := ecKey(t, elliptic.P256()), rsaKeys()[2048]
	peer, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := rsa.EncryptPKCS1v15(rand.Reader, &rs.PublicKey, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []piv.Slot{piv.SlotAuthentication, piv.SlotSignature, piv.SlotCardAuthentication} {
		_, key := keyIn(t, s, ec)
		if _, err := key.ECDH(t.Context(), peer.PublicKey()); !errors.Is(err, piv.ErrNotForSlot) {
			t.Errorf("ECDH with %v = %v", s, err)
		}
		_, key = keyIn(t, s, rs)
		if _, err := key.Decrypt(t.Context(), ct, nil); !errors.Is(err, piv.ErrNotForSlot) {
			t.Errorf("Decrypt with %v = %v", s, err)
		}
	}
	retired, _ := piv.RetiredSlot(1)
	for _, s := range []piv.Slot{piv.SlotKeyManagement, retired} {
		_, key := keyIn(t, s, ec)
		if _, err := key.Sign(t.Context(), digest(crypto.SHA256, "m"), crypto.SHA256); !errors.Is(err, piv.ErrNotForSlot) {
			t.Errorf("Sign with %v = %v", s, err)
		}
	}
}

// issue is a certificate for public: signed by signer, as ca has it, or
// self-signed where ca is nil (by signer if given, else by a new key).
func issue(t *testing.T, public crypto.PublicKey, ca *x509.Certificate, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "cardholder"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	parent := tmpl
	if ca != nil {
		parent = ca
	}
	if signer == nil {
		signer = ecKey(t, elliptic.P256())
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, public, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// authority is a CA certificate and its key.
func authority(t *testing.T) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key := ecKey(t, elliptic.P384())
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "PIV CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestAuthenticate(t *testing.T) {
	ca, caKey := authority(t)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	verify := x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}

	for _, tc := range []struct {
		slot  piv.Slot
		priv  crypto.Signer
		asked int
	}{
		{piv.SlotAuthentication, rsaKeys()[2048], 1},               // PKI-AUTH: the PIN
		{piv.SlotCardAuthentication, ecKey(t, elliptic.P384()), 0}, // PKI-CAK: none
	} {
		t.Run(tc.slot.String(), func(t *testing.T) {
			card := pivtest.NewCard()
			card.SetKey(tc.slot, tc.priv)
			card.SetCertificate(tc.slot, issue(t, tc.priv.Public(), ca, caKey))
			asked := 0
			c := selected(t, card)
			c.SetPINPrompt(pin(&asked))
			cert, chains, err := c.Authenticate(t.Context(), tc.slot, verify)
			if err != nil {
				t.Fatal(err)
			}
			if cert.Subject.CommonName != "cardholder" || len(chains) != 1 || asked != tc.asked {
				t.Errorf("Authenticate = %v, %d chains, asked %d", cert.Subject, len(chains), asked)
			}
		})
	}
}

func TestAuthenticateRefusesACertificateOutsideThePKI(t *testing.T) {
	ca, _ := authority(t)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	priv := ecKey(t, elliptic.P256())
	card := pivtest.NewCard()
	card.SetKey(piv.SlotCardAuthentication, priv)
	card.SetCertificate(piv.SlotCardAuthentication, issue(t, priv.Public(), nil, nil))
	if _, _, err := selected(t, card).Authenticate(t.Context(), piv.SlotCardAuthentication, x509.VerifyOptions{Roots: roots}); err == nil {
		t.Error("a self-signed certificate was taken")
	}
	if _, _, err := selected(t, card).Authenticate(t.Context(), piv.SlotSignature, x509.VerifyOptions{Roots: roots}); !errors.Is(err, piv.ErrNotForSlot) {
		t.Errorf("Authenticate with 9C = %v", err)
	}
}

func TestAuthenticateRefusesACardWithoutTheKey(t *testing.T) {
	ca, caKey := authority(t)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	card := pivtest.NewCard()
	card.SetKey(piv.SlotCardAuthentication, ecKey(t, elliptic.P256())) // not the certificate's
	card.SetCertificate(piv.SlotCardAuthentication, issue(t, ecKey(t, elliptic.P256()).Public(), ca, caKey))
	if _, _, err := selected(t, card).Authenticate(t.Context(), piv.SlotCardAuthentication, x509.VerifyOptions{Roots: roots}); err == nil {
		t.Error("a card whose key is not the certificate's was authenticated")
	}
}

// An operation the key's algorithm does not do says what it does instead.
func TestAnOperationTheAlgorithmDoesNot(t *testing.T) {
	priv := ecKey(t, elliptic.P256())
	_, key := keyIn(t, piv.SlotKeyManagement, priv)
	_, err := key.Decrypt(t.Context(), make([]byte, 256), nil)
	if err == nil || !strings.Contains(err.Error(), "the key is ECC; agree a secret with ECDH") {
		t.Errorf("Decrypt with an ECC key = %v", err)
	}
}
