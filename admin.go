package piv

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des" //nolint:gosec // SP 800-78-5 table 8 keeps 3DES for the administration key
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"

	"github.com/smartcard-go/piv/internal/wire"
)

// ErrAdministratorNotAuthenticated is a card that failed to prove it holds the
// administration key in mutual authentication: its answer to the challenge was
// not the challenge encrypted with the key.
var ErrAdministratorNotAuthenticated = errors.New("piv: the card's answer to the challenge is not the administration key's")

// administrationCipher is the block cipher of the PIV Card Application
// Administration Key: 3DES or AES, SP 800-78-5 table 8.
func administrationCipher(alg Algorithm, key []byte) (cipher.Block, error) {
	want := map[Algorithm]int{TripleDES: 24, AES128: 16, AES192: 24, AES256: 32}
	n, ok := want[alg]
	switch {
	case !ok:
		return nil, fmt.Errorf("%w: %v is not an administration key's algorithm", ErrUnsupportedKey, alg)
	case len(key) != n:
		return nil, fmt.Errorf("%w: an %v key of %d bytes, not %d", ErrUnsupportedKey, alg, len(key), n)
	case alg == TripleDES:
		return des.NewTripleDESCipher(key) //nolint:gosec // as SP 800-78-5 table 8 allows
	default:
		return aes.NewCipher(key)
	}
}

// AuthenticateAdministrator authenticates the client to the card as the PIV
// Card Application Administrator, and the card to the client, with the
// administration key (9B), as SP 800-73-5 part 2 Appendix A.2 has it: the
// card's witness is decrypted with key, and the card encrypts a challenge
// that is checked here. alg is the key's: [TripleDES], [AES128], [AES192] or
// [AES256]. key is the caller's to clear.
//
// Writing to the card, with PUT DATA and GENERATE ASYMMETRIC KEY PAIR, needs
// the administrator authenticated, for the rest of the transaction. A card
// that does not know the key fails with [iso7816.ErrSecurityNotSatisfied]; one
// whose key is of another algorithm, with [iso7816.ErrIncorrectP1P2]; one that
// does not prove it knows the key, with [ErrAdministratorNotAuthenticated].
func (c *Card) AuthenticateAdministrator(ctx context.Context, alg Algorithm, key []byte) error {
	block, err := administrationCipher(alg, key)
	if err != nil {
		return err
	}
	answer, err := c.generalAuthenticate(ctx, alg, wire.AdministrationKey, wire.AuthenticationTemplate{Witness: wire.Request})
	if err != nil {
		return fmt.Errorf("piv: authenticate the administrator: %w", err)
	}
	encrypted := answer.Witness
	if len(encrypted) != block.BlockSize() {
		return fmt.Errorf("piv: authenticate the administrator: a witness of %d bytes, not %d", len(encrypted), block.BlockSize())
	}
	witness := make([]byte, block.BlockSize())
	defer clear(witness)
	block.Decrypt(witness, encrypted)

	challenge := make([]byte, block.BlockSize())
	_, _ = rand.Read(challenge)
	answer, err = c.generalAuthenticate(ctx, alg, wire.AdministrationKey,
		wire.AuthenticationTemplate{Witness: witness, Challenge: challenge, Response: wire.Request})
	if err != nil {
		return fmt.Errorf("piv: authenticate the administrator: %w", err)
	}
	response := answer.Response
	want := make([]byte, block.BlockSize())
	block.Encrypt(want, challenge)
	if subtle.ConstantTimeCompare(response, want) != 1 {
		return ErrAdministratorNotAuthenticated
	}
	return nil
}

// AuthenticateAdministratorOneWay authenticates the client to the card as the
// administrator, as SP 800-73-5 part 2 Appendix A.1 has it: the card's
// challenge is encrypted with key. The card is not authenticated to the
// client: prefer [Card.AuthenticateAdministrator] where the card supports it.
func (c *Card) AuthenticateAdministratorOneWay(ctx context.Context, alg Algorithm, key []byte) error {
	block, err := administrationCipher(alg, key)
	if err != nil {
		return err
	}
	answer, err := c.generalAuthenticate(ctx, alg, wire.AdministrationKey, wire.AuthenticationTemplate{Challenge: wire.Request})
	if err != nil {
		return fmt.Errorf("piv: authenticate the administrator: %w", err)
	}
	challenge := answer.Challenge
	if len(challenge) != block.BlockSize() {
		return fmt.Errorf("piv: authenticate the administrator: a challenge of %d bytes, not %d", len(challenge), block.BlockSize())
	}
	response := make([]byte, block.BlockSize())
	block.Encrypt(response, challenge)
	if _, err := c.generalAuthenticate(ctx, alg, wire.AdministrationKey, wire.AuthenticationTemplate{Response: response}); err != nil {
		return fmt.Errorf("piv: authenticate the administrator: %w", err)
	}
	return nil
}
