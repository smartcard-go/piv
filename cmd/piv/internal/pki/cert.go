package pki

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"time"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/cmd/piv/internal/clierr"
)

// ecdhPublicKey is a public key that can be converted to an *ecdh.PublicKey,
// such as *ecdsa.PublicKey.
type ecdhPublicKey interface {
	ECDH() (*ecdh.PublicKey, error)
}

// CertPool reads one or more PEM certificates from path.
func CertPool(path string) (*x509.CertPool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, errors.New(path + " holds no PEM certificates")
	}
	return pool, nil
}

// VerifyOptions builds x509.VerifyOptions from PEM roots and optional intermediates paths.
func VerifyOptions(rootsPath, intermediatesPath string) (x509.VerifyOptions, error) {
	roots, err := CertPool(rootsPath)
	if err != nil {
		return x509.VerifyOptions{}, err
	}
	verify := x509.VerifyOptions{Roots: roots}
	if intermediatesPath != "" {
		if verify.Intermediates, err = CertPool(intermediatesPath); err != nil {
			return x509.VerifyOptions{}, err
		}
	}
	return verify, nil
}

// ReadCertificate reads a PEM or DER X.509 certificate from path.
func ReadCertificate(path string) (*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if block, _ := pem.Decode(b); block != nil && block.Type == "CERTIFICATE" {
		b = block.Bytes
	}
	return x509.ParseCertificate(b)
}

// ReadPublicKey reads a PEM PUBLIC KEY or CERTIFICATE from path.
func ReadPublicKey(path string) (crypto.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	switch {
	case block == nil:
		return nil, fmt.Errorf("%s holds no PEM", path)
	case block.Type == "PUBLIC KEY":
		return x509.ParsePKIXPublicKey(block.Bytes)
	case block.Type == "CERTIFICATE":
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		return cert.PublicKey, nil
	}
	return nil, fmt.Errorf("%s holds a %s, not a PUBLIC KEY or CERTIFICATE", path, block.Type)
}

// ReadECDHPublicKey reads an ECC public key or certificate from path as *ecdh.PublicKey.
func ReadECDHPublicKey(path string) (*ecdh.PublicKey, error) {
	public, err := ReadPublicKey(path)
	if err != nil {
		return nil, err
	}
	k, ok := public.(ecdhPublicKey)
	if !ok {
		return nil, clierr.Usage("%s holds a %T, not an ECC key", path, public)
	}
	return k.ECDH()
}

// SelfSigned creates a self-signed X.509 certificate for key valid for days.
func SelfSigned(ctx context.Context, key *piv.Key, subject *pkix.Name, days int) (*x509.Certificate, error) {
	limit := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 127), big.NewInt(1))
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	serial.Add(serial, big.NewInt(1))
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      *subject,
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.AddDate(0, 0, days),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key.Signer(ctx))
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// VerifySignature checks sig over digest under public using ECDSA, RSA PKCS #1 v1.5, or RSA-PSS.
func VerifySignature(public crypto.PublicKey, h crypto.Hash, digest, sig []byte, pss bool) error {
	switch k := public.(type) {
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(k, digest, sig) {
			return errors.New("not by this ECC key")
		}
		return nil
	case *rsa.PublicKey:
		if pss {
			return rsa.VerifyPSS(k, h, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto})
		}
		return rsa.VerifyPKCS1v15(k, h, digest, sig)
	}
	return fmt.Errorf("a key of type %T", public)
}
