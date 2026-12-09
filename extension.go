package piv

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"fmt"
	"slices"
	"sync"
)

// What a card maker adds beyond SP 800-73-5: key algorithms SP 800-78-5
// does not list, registered with RegisterKeyAlgorithm. The rest of the
// package is the standard.

// KeyAlgorithm is an asymmetric algorithm SP 800-78-5 does not list, a card
// maker's, registered globally with [RegisterKeyAlgorithm] or scoped to a
// transaction or card with [WithKeyAlgorithm] and [Card.AddKeyAlgorithm]. For
// SP 800-78-5's own algorithms the package does what the standard says; for a
// key of a registered one, it hands each operation to a function here, which
// uses the card through [Key.Challenge] or [Key.Exponentiate] and checks the
// card's answer before returning it, as the package does its own. A nil
// function is an operation the algorithm does not do.
type KeyAlgorithm struct {
	// ID is the algorithm's identifier, as GENERAL AUTHENTICATE's P1 and
	// GENERATE ASYMMETRIC KEY PAIR's mechanism (80) name it.
	ID Algorithm

	// Owns reports whether public is a key of the algorithm.
	Owns func(public crypto.PublicKey) bool

	// ParsePublicKey is the public key in t, as the card answered GENERATE
	// ASYMMETRIC KEY PAIR for the algorithm.
	ParsePublicKey func(t PublicKeyTemplate) (crypto.PublicKey, error)

	// Sign, Decrypt and ECDH do what [Key.Sign], [Key.Decrypt] and
	// [Key.ECDH] do, for a key of the algorithm, through Key.Challenge and
	// Key.Exponentiate.
	Sign    func(ctx context.Context, k *Key, digest []byte, opts crypto.SignerOpts) ([]byte, error)
	Decrypt func(ctx context.Context, k *Key, ciphertext []byte, opts crypto.DecrypterOpts) ([]byte, error)
	ECDH    func(ctx context.Context, k *Key, peer *ecdh.PublicKey) ([]byte, error)
}

// PublicKeyTemplate is a public key encoded as SP 800-73-5 part 2 table 12
// has it, as [ParsePublicKey] hands it to a registered algorithm: the
// elements the standard names, and every element, for a card maker's.
type PublicKeyTemplate struct {
	Modulus  []byte // 81: an RSA key's
	Exponent []byte // 82: an RSA key's public exponent
	Point    []byte // 86: an ECC key's point, 04 ‖ X ‖ Y, or another key's encoding
	Raw      []byte // every element, as ParsePublicKey was given them
}

// registered are the algorithms RegisterKeyAlgorithm registered.
var registered struct {
	sync.RWMutex

	algorithms []*KeyAlgorithm
}

// validateKeyAlgorithm checks that a is a non-standard KeyAlgorithm with the
// required callbacks populated.
func validateKeyAlgorithm(a KeyAlgorithm) error {
	if a.Owns == nil || a.ParsePublicKey == nil {
		return errorf("key algorithm %v without Owns or ParsePublicKey", a.ID)
	}
	if isStandardAlgorithm(a.ID) {
		return errorf("key algorithm %v is one of SP 800-78-5's", a.ID)
	}
	return nil
}

// RegisterKeyAlgorithm registers a, for every card the program speaks to, as
// database/sql registers a driver: a card maker's package does it when the
// program starts, in a function its users call or in its init function.
// Where two card makers give one identifier different meanings in the same
// program, use [WithKeyAlgorithm] or [Card.AddKeyAlgorithm] instead.
//
// It panics where a's identifier is one of SP 800-78-5's, or registered
// already: two makers may give one identifier different meanings, and a
// program that uses both must find that out at once. It panics, too, where
// Owns or ParsePublicKey is nil.
func RegisterKeyAlgorithm(a KeyAlgorithm) {
	if err := validateKeyAlgorithm(a); err != nil {
		panic("piv: RegisterKeyAlgorithm: " + err.Error())
	}
	registered.Lock()
	defer registered.Unlock()
	if slices.ContainsFunc(registered.algorithms, func(r *KeyAlgorithm) bool { return r.ID == a.ID }) {
		panic(fmt.Sprintf("piv: RegisterKeyAlgorithm of %v, registered already", a.ID))
	}
	registered.algorithms = append(registered.algorithms, &a)
}

// findAlgorithmByID returns the scoped or globally registered algorithm id
// names. Scoped algorithms in extra take precedence over global registrations.
func findAlgorithmByID(id Algorithm, extra []*KeyAlgorithm) (*KeyAlgorithm, bool) {
	if i := slices.IndexFunc(extra, func(a *KeyAlgorithm) bool { return a.ID == id }); i >= 0 {
		return extra[i], true
	}
	return registeredFor(id)
}

// findAlgorithmByKey returns the scoped or globally registered algorithm that
// owns public. Scoped algorithms in extra take precedence over global
// registrations.
func findAlgorithmByKey(public crypto.PublicKey, extra []*KeyAlgorithm) (*KeyAlgorithm, bool) {
	if i := slices.IndexFunc(extra, func(a *KeyAlgorithm) bool { return a.Owns(public) }); i >= 0 {
		return extra[i], true
	}
	return registeredOf(public)
}

// registeredFor is the registered algorithm id names.
func registeredFor(id Algorithm) (*KeyAlgorithm, bool) {
	registered.RLock()
	defer registered.RUnlock()
	i := slices.IndexFunc(registered.algorithms, func(a *KeyAlgorithm) bool { return a.ID == id })
	if i < 0 {
		return nil, false
	}
	return registered.algorithms[i], true
}

// registeredOf is the registered algorithm public is a key of.
func registeredOf(public crypto.PublicKey) (*KeyAlgorithm, bool) {
	registered.RLock()
	defer registered.RUnlock()
	i := slices.IndexFunc(registered.algorithms, func(a *KeyAlgorithm) bool { return a.Owns(public) })
	if i < 0 {
		return nil, false
	}
	return registered.algorithms[i], true
}
