// Package pki delegates X.509 certificate, distinguished name, and CRL/OCSP
// revocation helpers to github.com/smartcard-go/clikit/pki.
package pki

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/x509"
	"crypto/x509/pkix"

	clipki "github.com/smartcard-go/clikit/pki"

	"github.com/smartcard-go/piv"
)

// Type aliases forwarding revocation types to clikit/pki.
type (
	FetchCRLFunc      = clipki.FetchCRLFunc
	FetchOCSPFunc     = clipki.FetchOCSPFunc
	RevocationOptions = clipki.RevocationOptions
	RevocationResult  = clipki.RevocationResult
)

var (
	ParseName        = clipki.ParseName
	CertPool         = clipki.CertPool
	VerifyOptions    = clipki.VerifyOptions
	ReadCertificate  = clipki.ReadCertificate
	VerifySignature  = clipki.VerifySignature
	DefaultFetchCRL  = clipki.DefaultFetchCRL
	DefaultFetchOCSP = clipki.DefaultFetchOCSP
	ParseCRL         = clipki.ParseCRL
	CheckRevocation  = clipki.CheckRevocation
)

// ReadPublicKey reads a PEM PUBLIC KEY or CERTIFICATE from path.
func ReadPublicKey(path string) (crypto.PublicKey, error) {
	return clipki.ReadPublicKey(path, nil)
}

// ReadECDHPublicKey reads an ECC public key or certificate from path as *ecdh.PublicKey.
func ReadECDHPublicKey(path string) (*ecdh.PublicKey, error) {
	return clipki.ReadECDHPublicKey(path, nil)
}

// SelfSigned creates a self-signed X.509 certificate for key valid for days.
func SelfSigned(ctx context.Context, key *piv.Key, subject *pkix.Name, days int) (*x509.Certificate, error) {
	return clipki.SelfSigned(key.Signer(ctx), subject, days)
}
