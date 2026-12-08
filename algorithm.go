package piv

//go:generate go tool -modfile=tools/go.mod enumer -type=Algorithm -linecomment -output algorithm_enumer.go

// Algorithm is a cryptographic algorithm identifier of SP 800-78-5, as a card
// lists those it supports.
type Algorithm byte

const (
	TripleDES    Algorithm = 0x03 // 3DES
	RSA1024      Algorithm = 0x06 // RSA 1024
	RSA3072      Algorithm = 0x05 // RSA 3072
	RSA2048      Algorithm = 0x07 // RSA 2048
	AES128       Algorithm = 0x08 // AES-128
	AES192       Algorithm = 0x0A // AES-192
	AES256       Algorithm = 0x0C // AES-256
	ECCP256      Algorithm = 0x11 // ECC P-256
	ECCP384      Algorithm = 0x14 // ECC P-384
	CipherSuite2 Algorithm = 0x27 // secure messaging cipher suite 2
	CipherSuite7 Algorithm = 0x2E // secure messaging cipher suite 7
)
