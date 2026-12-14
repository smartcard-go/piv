package pivtest_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"fmt"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
)

// A card with a key and its certificate in the authentication slot, used
// through package piv as a card in a reader would be.
func Example() {
	ctx := context.Background()
	card := pivtest.NewCard()
	_, cert := card.GenerateKey(piv.SlotAuthentication, piv.ECCP256)

	digest := sha256.Sum256([]byte("a challenge"))
	sig, err := piv.Do(ctx, card, func(c *piv.Card) ([]byte, error) {
		if err := c.VerifyPIN(ctx, piv.ApplicationPIN, []byte("123456")); err != nil {
			return nil, err
		}
		key, err := c.Key(ctx, piv.SlotAuthentication)
		if err != nil {
			return nil, err
		}
		return key.Sign(ctx, digest[:], crypto.SHA256)
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(ecdsa.VerifyASN1(cert.PublicKey.(*ecdsa.PublicKey), digest[:], sig))
	// Output: true
}
