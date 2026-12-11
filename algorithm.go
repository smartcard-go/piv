package piv

import "fmt"

// Algorithm is a cryptographic algorithm identifier of SP 800-78-5, as a card
// lists those it supports.
type Algorithm byte

const (
	TripleDES    Algorithm = 0x03 // 3DES
	RSA3072      Algorithm = 0x05 // RSA 3072
	RSA1024      Algorithm = 0x06 // RSA 1024
	RSA2048      Algorithm = 0x07 // RSA 2048
	AES128       Algorithm = 0x08 // AES-128
	AES192       Algorithm = 0x0A // AES-192
	AES256       Algorithm = 0x0C // AES-256
	ECCP256      Algorithm = 0x11 // ECC P-256
	ECCP384      Algorithm = 0x14 // ECC P-384
	CipherSuite2 Algorithm = 0x27 // secure messaging cipher suite 2
	CipherSuite7 Algorithm = 0x2E // secure messaging cipher suite 7
)

// String returns the name of a, or its identifier in hex where it is not one
// of SP 800-78-5's.
func (a Algorithm) String() string {
	switch a {
	case TripleDES:
		return "3DES"
	case RSA3072:
		return "RSA 3072"
	case RSA1024:
		return "RSA 1024"
	case RSA2048:
		return "RSA 2048"
	case AES128:
		return "AES-128"
	case AES192:
		return "AES-192"
	case AES256:
		return "AES-256"
	case ECCP256:
		return "ECC P-256"
	case ECCP384:
		return "ECC P-384"
	case CipherSuite2:
		return "secure messaging cipher suite 2"
	case CipherSuite7:
		return "secure messaging cipher suite 7"
	default:
		return fmt.Sprintf("%02X", byte(a))
	}
}

// isStandardAlgorithm reports whether a is one of SP 800-78-5's algorithm
// identifiers or SP 800-73-5 part 2's cipher suites.
func isStandardAlgorithm(a Algorithm) bool {
	switch a {
	case TripleDES, RSA3072, RSA1024, RSA2048, AES128, AES192, AES256, ECCP256, ECCP384, CipherSuite2, CipherSuite7:
		return true
	}
	return false
}
