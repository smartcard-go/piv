package piv_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"log"
	"time"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
)

// Read the PIV authentication certificate. A pivtest.Card stands in for a
// card in a reader: anything that is a piv.Transport would do.
func Example() {
	ctx := context.Background()
	card := pivtest.NewCard()
	card.GenerateKey(piv.SlotAuthentication, piv.ECCP256) // a key, and a certificate for it

	cert, err := piv.Do(ctx, card, func(c *piv.Card) (*x509.Certificate, error) {
		return c.Certificate(ctx, piv.SlotAuthentication)
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(cert.Subject.CommonName)
	// Output: pivtest 9A (PIV authentication)
}

// Do runs work that must happen together in one transaction: here, as the
// administrator, generating a key.
func ExampleDo() {
	ctx := context.Background()
	card := pivtest.NewCard()

	key, err := piv.Do(ctx, card, func(c *piv.Card) (*piv.Key, error) {
		if err := c.AuthenticateAdministrator(ctx, piv.AES128, pivtest.DefaultAdministrationKey); err != nil {
			return nil, err
		}
		return c.GenerateKey(ctx, piv.SlotSignature, piv.ECCP256)
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(key.Slot(), key.Algorithm())
	// Output: 9C (digital signature) ECC P-256
}

// A Signer is a key for as long as the program runs, a crypto.Signer for
// crypto/tls or crypto/x509: each signature is a transaction of its own.
func ExampleNewSigner() {
	ctx := context.Background()
	card := pivtest.NewCard()
	card.SetPIN("123456", 3)
	card.GenerateKey(piv.SlotAuthentication, piv.ECCP256)

	askPIN := piv.WithPIN(func(context.Context, piv.Reference) ([]byte, error) {
		return []byte("123456"), nil // ask the cardholder for the PIN the Reference names
	})
	s, err := piv.NewSigner(ctx, card, piv.SlotAuthentication, nil, askPIN)
	if err != nil {
		log.Fatal(err)
	}

	digest := sha256.Sum256([]byte("a message"))
	sig, err := s.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(ecdsa.VerifyASN1(s.Public().(*ecdsa.PublicKey), digest[:], sig))
	// Output: true
}

// A Decrypter is a key management key for as long as the program runs.
func ExampleNewDecrypter() {
	ctx := context.Background()
	card := pivtest.NewCard()
	card.SetPIN("123456", 3)
	card.GenerateKey(piv.SlotKeyManagement, piv.RSA2048)

	askPIN := piv.WithPIN(func(context.Context, piv.Reference) ([]byte, error) { return []byte("123456"), nil })
	d, err := piv.NewDecrypter(ctx, card, piv.SlotKeyManagement, nil, askPIN)
	if err != nil {
		log.Fatal(err)
	}
	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, d.Public().(*rsa.PublicKey), []byte("a session key"), nil)
	if err != nil {
		log.Fatal(err)
	}
	opCtx, cancel := context.WithTimeout(ctx, time.Minute) // for this decryption alone
	defer cancel()
	plaintext, err := d.DecryptContext(opCtx, ciphertext, &rsa.OAEPOptions{Hash: crypto.SHA256})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s\n", plaintext)
	// Output: a session key
}

// A wrong PIN says how many tries are left.
func ExampleVerificationStatusOf() {
	ctx := context.Background()
	card := pivtest.NewCard()
	card.SetPIN("123456", 3)

	_, err := piv.Do(ctx, card, func(c *piv.Card) (struct{}, error) {
		return struct{}{}, c.VerifyPIN(ctx, piv.ApplicationPIN, []byte("654321"))
	})
	if st, ok := piv.VerificationStatusOf(err); ok {
		fmt.Println(st.Retries, "tries left, blocked:", st.Blocked)
	}
	// Output: 2 tries left, blocked: false
}

// Get reads a data object into its type; the Printed Information wants the
// PIN first.
func ExampleCard_Get() {
	ctx := context.Background()
	card := pivtest.NewCard()
	card.SetPIN("123456", 3)
	card.Set(piv.PrintedInformation{
		Name:                   "A. Person",
		EmployeeAffiliation:    "Employee",
		Expiry:                 time.Date(2030, time.January, 1, 0, 0, 0, 0, time.UTC),
		AgencyCardSerialNumber: "12345",
		IssuerIdentification:   "NIST",
	})

	printed, err := piv.Do(ctx, card, func(c *piv.Card) (*piv.PrintedInformation, error) {
		if err := c.VerifyPIN(ctx, piv.ApplicationPIN, []byte("123456")); err != nil {
			return nil, err
		}
		return c.Get[piv.PrintedInformation](ctx)
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(printed.Name, printed.Expiry.Format(time.DateOnly))
	// Output: A. Person 2030-01-01
}

// An object a card holds that leaves a mandatory element out is read as far
// as it goes; Conformance says what it lacks.
func ExampleConformance() {
	ctx := context.Background()
	card := pivtest.NewCard()
	card.SetPIN("123456", 3)
	value := append([]byte{0x01, 9}, "A. Person"...)       // the name
	value = append(append(value, 0x04, 9), "2030JAN01"...) // and the expiry date, alone
	card.SetObject(piv.ObjectPrintedInformation, value)

	printed, err := piv.Do(ctx, card, func(c *piv.Card) (*piv.PrintedInformation, error) {
		if err := c.VerifyPIN(ctx, piv.ApplicationPIN, []byte("123456")); err != nil {
			return nil, err
		}
		return c.Get[piv.PrintedInformation](ctx)
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(printed.Name)
	fmt.Println(piv.Conformance(printed))
	// Output:
	// A. Person
	// piv: object 5FC109 is not as SP 800-73-5 part 1 has it: the employee affiliation (02) is missing; the agency card serial number (05) is missing; the issuer identification (06) is missing
}

// Certificates ranges over the slots that hold one.
func ExampleCard_Certificates() {
	ctx := context.Background()
	card := pivtest.NewCard()
	card.GenerateKey(piv.SlotAuthentication, piv.ECCP256)
	card.GenerateKey(piv.SlotKeyManagement, piv.ECCP384)

	_, err := piv.Do(ctx, card, func(c *piv.Card) (struct{}, error) {
		for sc, err := range c.Certificates(ctx) {
			if err != nil {
				return struct{}{}, err
			}
			fmt.Println(sc.Slot, sc.Certificate.PublicKeyAlgorithm)
		}
		return struct{}{}, nil
	})
	if err != nil {
		log.Fatal(err)
	}
	// Output:
	// 9A (PIV authentication) ECDSA
	// 9D (key management) ECDSA
}

// A slot is text too: its key reference, or its name.
func ExampleSlot_UnmarshalText() {
	for _, text := range []string{"9c", "key-management", "retired-3"} {
		var s piv.Slot
		if err := s.UnmarshalText([]byte(text)); err != nil {
			log.Fatal(err)
		}
		fmt.Println(s)
	}
	// Output:
	// 9C (digital signature)
	// 9D (key management)
	// 84 (retired key management 3)
}

// A card maker's command may answer with a public key encoded as SP 800-73-5
// part 2 table 12 encodes one, as GENERATE ASYMMETRIC KEY PAIR does: here,
// the point (86) of an ECC P-256 key, as a command that reads a slot's
// metadata might give it.
func ExampleParsePublicKey() {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	point, err := key.PublicKey.Bytes() // 04 ‖ X ‖ Y
	if err != nil {
		log.Fatal(err)
	}
	elements := append([]byte{0x86, byte(len(point))}, point...)

	public, err := piv.ParsePublicKey(piv.ECCP256, elements)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(public.(*ecdsa.PublicKey).Equal(&key.PublicKey), public.(*ecdsa.PublicKey).Curve.Params().Name)
	// Output: true P-256
}
