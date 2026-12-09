package piv_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"testing"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/iso7816test"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
)

func administrationKey(t *testing.T, n int) []byte {
	t.Helper()
	k := make([]byte, n)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

// administered is a selected card whose administrator is authenticated.
func administered(t *testing.T, card *pivtest.Card) *piv.Card {
	t.Helper()
	c := selected(t, card)
	if err := c.AuthenticateAdministrator(t.Context(), piv.AES128, pivtest.DefaultAdministrationKey); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAuthenticateTheAdministrator(t *testing.T) {
	for alg, n := range map[piv.Algorithm]int{piv.TripleDES: 24, piv.AES128: 16, piv.AES192: 24, piv.AES256: 32} {
		t.Run(alg.String(), func(t *testing.T) {
			key := administrationKey(t, n)
			for name, auth := range map[string]func(*piv.Card) error{
				"mutual (A.2)":  func(c *piv.Card) error { return c.AuthenticateAdministrator(t.Context(), alg, key) },
				"one-way (A.1)": func(c *piv.Card) error { return c.AuthenticateAdministratorOneWay(t.Context(), alg, key) },
			} {
				card := pivtest.NewCard()
				card.SetAdministrationKey(alg, key)
				if err := auth(selected(t, card)); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if !card.Administrator() {
					t.Errorf("%s: the card's security status is not set", name)
				}
			}
		})
	}
}

func TestAWrongAdministrationKey(t *testing.T) {
	card := pivtest.NewCard()
	c := selected(t, card)
	wrong := administrationKey(t, 16)
	if err := c.AuthenticateAdministrator(t.Context(), piv.AES128, wrong); !errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
		t.Errorf("mutual: %v, want ErrSecurityNotSatisfied", err)
	}
	if err := c.AuthenticateAdministratorOneWay(t.Context(), piv.AES128, wrong); !errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
		t.Errorf("one-way: %v, want ErrSecurityNotSatisfied", err)
	}
	if err := c.AuthenticateAdministrator(t.Context(), piv.AES256, administrationKey(t, 32)); !errors.Is(err, iso7816.ErrIncorrectP1P2) {
		t.Errorf("another algorithm: %v, want ErrIncorrectP1P2", err)
	}
	if card.Administrator() {
		t.Error("the administrator is authenticated")
	}
}

func TestAnAdministrationKeyOfTheWrongSizeIsNotSent(t *testing.T) {
	card := iso7816test.NewReplay(iso7816test.Exchange{
		Command:  "00 A4 04 00 09 A0 00 00 03 08 00 00 10 00 00",
		Response: "61 11 4F 06 00 00 10 00 01 00 79 07 4F 05 A0 00 00 03 08 90 00",
	})
	c, err := piv.Select(t.Context(), card)
	if err != nil {
		t.Fatal(err)
	}
	for alg, n := range map[piv.Algorithm]int{piv.AES128: 24, piv.TripleDES: 16, piv.ECCP256: 32} {
		if err := c.AuthenticateAdministrator(t.Context(), alg, make([]byte, n)); !errors.Is(err, piv.ErrUnsupportedKey) {
			t.Errorf("%v with %d bytes: %v", alg, n, err)
		}
	}
	if err := card.Done(); err != nil {
		t.Error(err)
	}
}

// liar answers as card does, but with every response (82) to the
// administration key changed: a card that does not know the key.
type liar struct{ card *pivtest.Card }

func (l liar) Transmit(ctx context.Context, command []byte) ([]byte, error) {
	answer, err := l.card.Transmit(ctx, command)
	if err == nil && len(command) > 3 && command[1] == 0x87 && command[3] == 0x9B && len(answer) > 6 && answer[2] == 0x82 {
		answer[4] ^= 0xFF
	}
	return answer, err
}

func TestACardThatDoesNotKnowTheKeyIsCaught(t *testing.T) {
	c, err := piv.Select(t.Context(), liar{pivtest.NewCard()})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.AuthenticateAdministrator(t.Context(), piv.AES128, pivtest.DefaultAdministrationKey); !errors.Is(err, piv.ErrAdministratorNotAuthenticated) {
		t.Errorf("AuthenticateAdministrator = %v, want ErrAdministratorNotAuthenticated", err)
	}
}

func TestPutObject(t *testing.T) {
	card := pivtest.NewCard()
	c := administered(t, card)
	value := tlv.Append(nil, 0x01, []byte("A. Person"))
	if err := c.PutObject(t.Context(), piv.ObjectPrintedInformation, value); err != nil {
		t.Fatal(err)
	}
	if err := c.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte("123456")); err != nil {
		t.Fatal(err)
	}
	got, err := c.Object(t.Context(), piv.ObjectPrintedInformation)
	if err != nil || !bytes.Equal(got, value) {
		t.Errorf("Object = % X, %v", got, err)
	}
	if err := c.PutObject(t.Context(), piv.ObjectPrintedInformation, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Object(t.Context(), piv.ObjectPrintedInformation); !errors.Is(err, piv.ErrEmpty) {
		t.Errorf("an emptied object: %v, want ErrEmpty", err)
	}
}

// §3.3.1 table 10: 5C, the tag, then 53, the value.
func TestPutDataIsTable10s(t *testing.T) {
	card := iso7816test.NewReplay(
		iso7816test.Exchange{Command: "00 A4 04 00 09 A0 00 00 03 08 00 00 10 00 00", Response: "61 11 4F 06 00 00 10 00 01 00 79 07 4F 05 A0 00 00 03 08 90 00"},
		iso7816test.Exchange{Command: "00 DB 3F FF 0A 5C 03 5FC10C 53 03 C1 01 00", Response: "90 00"},
		iso7816test.Exchange{Command: "00 DB 3F FF 09 7E 07 5F2F 02 4000 4F 00", Response: "90 00"},
	)
	c, err := piv.Select(t.Context(), card)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.PutObject(t.Context(), piv.ObjectKeyHistory, []byte{0xC1, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	if err := c.PutObject(t.Context(), piv.ObjectDiscovery, []byte{0x5F, 0x2F, 0x02, 0x40, 0x00, 0x4F, 0x00}); err != nil {
		t.Fatal(err)
	}
	if err := card.Done(); err != nil {
		t.Error(err)
	}
}

func TestPutDataWantsTheAdministrator(t *testing.T) {
	c := selected(t, pivtest.NewCard())
	if err := c.PutObject(t.Context(), piv.ObjectKeyHistory, []byte{0xC1, 0x01, 0x00}); !errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
		t.Errorf("PutObject = %v, want ErrSecurityNotSatisfied", err)
	}
}

func TestPutAndDeleteACertificate(t *testing.T) {
	cert := certificate(t, "put")
	for name, put := range map[string]func(*piv.Card) error{
		"plain":      func(c *piv.Card) error { return c.PutCertificate(t.Context(), piv.SlotSignature, cert) },
		"compressed": func(c *piv.Card) error { return c.PutCompressedCertificate(t.Context(), piv.SlotSignature, cert) },
	} {
		c := administered(t, pivtest.NewCard())
		if err := put(c); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := c.Certificate(t.Context(), piv.SlotSignature)
		if err != nil || !got.Equal(cert) {
			t.Errorf("%s: Certificate = %v, %v", name, got.Subject, err)
		}
		if err := c.DeleteCertificate(t.Context(), piv.SlotSignature); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Certificate(t.Context(), piv.SlotSignature); !errors.Is(err, iso7816.ErrFileNotFound) {
			t.Errorf("%s: a deleted certificate: %v", name, err)
		}
	}
}

func TestGenerateAKeyAndUseIt(t *testing.T) {
	for _, alg := range []piv.Algorithm{piv.ECCP256, piv.ECCP384, piv.RSA2048} {
		t.Run(alg.String(), func(t *testing.T) {
			card := pivtest.NewCard()
			c := administered(t, card)
			key, err := c.GenerateKey(t.Context(), piv.SlotCardAuthentication, alg)
			if err != nil {
				t.Fatal(err)
			}
			if key.Algorithm() != alg {
				t.Errorf("Algorithm = %v", key.Algorithm())
			}
			want := card.Key(piv.SlotCardAuthentication).Public().(publicKey)
			if !want.Equal(key.Public()) {
				t.Error("the public key is not the card's")
			}
			d := digest(crypto.SHA256, "generated")
			sig, err := key.Sign(t.Context(), d, crypto.SHA256)
			if err != nil {
				t.Fatal(err)
			}
			switch pub := key.Public().(type) {
			case *ecdsa.PublicKey:
				if !ecdsa.VerifyASN1(pub, d, sig) {
					t.Error("the signature does not verify")
				}
			case *rsa.PublicKey:
				if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, d, sig); err != nil {
					t.Error(err)
				}
			}
		})
	}
}

func TestGenerateKeyWhereTheSpecDoesNotAllowIt(t *testing.T) {
	c := administered(t, pivtest.NewCard())
	retired, _ := piv.RetiredSlot(1)
	if _, err := c.GenerateKey(t.Context(), retired, piv.ECCP256); !errors.Is(err, piv.ErrNotForSlot) {
		t.Errorf("in a retired slot: %v", err)
	}
	if _, err := c.GenerateKey(t.Context(), piv.SlotSignature, piv.AES128); !errors.Is(err, piv.ErrUnsupportedKey) {
		t.Errorf("an AES key: %v", err)
	}
	if _, err := selected(t, pivtest.NewCard()).GenerateKey(t.Context(), piv.SlotSignature, piv.ECCP256); !errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
		t.Errorf("without the administrator: %v", err)
	}
}

// §3.3.2: AC { 80 alg }, and the public key in 7F49.
func TestGenerateKeyIsTable11s(t *testing.T) {
	point := make([]byte, 65)
	point[0] = 0x04
	card2 := iso7816test.NewReplay(
		iso7816test.Exchange{Command: "00 A4 04 00 09 A0 00 00 03 08 00 00 10 00 00", Response: "61 11 4F 06 00 00 10 00 01 00 79 07 4F 05 A0 00 00 03 08 90 00"},
		iso7816test.Exchange{Command: "00 47 00 9C 05 AC 03 80 01 11 00", Response: fmt.Sprintf("7F49 43 86 41 %X 90 00", point)},
	)
	c, err := piv.Select(t.Context(), card2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.GenerateKey(t.Context(), piv.SlotSignature, piv.ECCP256); err == nil {
		t.Error("a point that is not on the curve was taken")
	}
	if err := card2.Done(); err != nil {
		t.Error(err)
	}
}

// A card holds so much of an object: PUT DATA of more is refused with 6A84,
// and the object is left as it was.
func TestObjectCapacity(t *testing.T) {
	card := pivtest.NewCard()
	card.SetObjectCapacity(100)
	c := administered(t, card)
	if err := c.PutObject(t.Context(), piv.ObjectKeyHistory, bytes.Repeat([]byte{0x01}, 60)); err != nil {
		t.Fatalf("an object within the capacity: %v", err)
	}
	err := c.PutObject(t.Context(), piv.ObjectKeyHistory, bytes.Repeat([]byte{0x02}, 300))
	if !errors.Is(err, iso7816.ErrNotEnoughMemory) {
		t.Errorf("an object past the capacity: %v, want ErrNotEnoughMemory", err)
	}
	got, err := c.Object(t.Context(), piv.ObjectKeyHistory)
	if err != nil || !bytes.Equal(got, bytes.Repeat([]byte{0x01}, 60)) {
		t.Errorf("the object is now %x, %v", got, err)
	}
}

// publicKey is a public key that compares itself with another, as every
// public key of the standard library does.
type publicKey interface {
	Equal(other crypto.PublicKey) bool
}

// SYM-CAK: the card encrypts a random challenge with the symmetric card
// authentication key, and the answer is checked with the key the relying
// party holds.
func TestSymmetricCardAuthentication(t *testing.T) {
	ctx := t.Context()
	aesKey := bytes.Repeat([]byte{0x42}, 16)
	desKey := bytes.Repeat([]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF}, 3)
	for _, tc := range []struct {
		alg piv.Algorithm
		key []byte
	}{{piv.AES128, aesKey}, {piv.TripleDES, desKey}} {
		card := pivtest.NewCard()
		card.SetSymmetricCardAuthenticationKey(tc.alg, tc.key)
		c := selected(t, card)
		if err := c.AuthenticateSymmetric(ctx, tc.alg, tc.key); err != nil {
			t.Errorf("%v: %v", tc.alg, err)
		}
		other := bytes.Clone(tc.key)
		other[0] ^= 0xFF
		if err := c.AuthenticateSymmetric(ctx, tc.alg, other); !errors.Is(err, piv.ErrCardNotAuthenticated) {
			t.Errorf("%v with another key: %v, want ErrCardNotAuthenticated", tc.alg, err)
		}
	}

	c := selected(t, pivtest.NewCard()) // no symmetric key in 9E
	if err := c.AuthenticateSymmetric(ctx, piv.AES128, aesKey); !errors.Is(err, piv.ErrIncorrectP1P2) {
		t.Errorf("a card without the key: %v, want ErrIncorrectP1P2", err)
	}
	if err := c.AuthenticateSymmetric(ctx, piv.AES256, aesKey); !errors.Is(err, piv.ErrUnsupportedKey) {
		t.Errorf("an AES-256 key of 16 bytes: %v, want ErrUnsupportedKey", err)
	}
	if err := c.AuthenticateSymmetric(ctx, piv.ECCP256, aesKey); !errors.Is(err, piv.ErrUnsupportedKey) {
		t.Errorf("an asymmetric algorithm: %v, want ErrUnsupportedKey", err)
	}
}
