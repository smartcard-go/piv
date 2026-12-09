package main

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"os"

	"github.com/urfave/cli/v3"
)

// The flags of the signer of what an issuer writes: here, a card's secure
// messaging CVC.
func signerFlags() []cli.Flag {
	return []cli.Flag{
		&cli.StringFlag{Name: "signer-cert", Required: true, Usage: "the content signing certificate, PEM in `FILE`"},
		&cli.StringFlag{Name: "signer-key", Required: true, Usage: "its private key, PEM in `FILE`: PKCS #8, or an EC or RSA key"},
		&cli.StringFlag{Name: "digest", Value: "sha256", Usage: "the signature's `HASH`: sha256, sha384 or sha512"},
	}
}

// contentSigner is the signer the flags name.
type contentSigner struct {
	cert *x509.Certificate
	key  crypto.Signer
	hash crypto.Hash
}

func signerOf(cmd *cli.Command) (contentSigner, error) {
	digest := cmd.String("digest")
	if digest == "" { // a command whose signature's hash is the suite's
		digest = "sha256"
	}
	h, ok := map[string]crypto.Hash{"sha256": crypto.SHA256, "sha384": crypto.SHA384, "sha512": crypto.SHA512}[digest]
	if !ok {
		return contentSigner{}, usage("--digest %q: sha256, sha384 or sha512", cmd.String("digest"))
	}
	b, err := os.ReadFile(cmd.String("signer-cert"))
	if err != nil {
		return contentSigner{}, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return contentSigner{}, usage("--signer-cert %s holds no PEM certificate", cmd.String("signer-cert"))
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return contentSigner{}, err
	}
	key, err := readPrivateKey(cmd.String("signer-key"))
	if err != nil {
		return contentSigner{}, err
	}
	if pub, ok := key.Public().(publicKey); !ok || !pub.Equal(cert.PublicKey) {
		return contentSigner{}, usage("--signer-key is not the key of --signer-cert")
	}
	return contentSigner{cert: cert, key: key, hash: h}, nil
}

// readPrivateKey reads a PEM private key: PKCS #8, SEC 1 or PKCS #1.
func readPrivateKey(path string) (crypto.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, usage("%s holds no PEM", path)
	}
	var key any
	switch block.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	default:
		return nil, usage("%s holds a %s, not a private key (an encrypted one is not taken)", path, block.Type)
	}
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, usage("%s holds a key of type %T, which does not sign", path, key)
	}
	return signer, nil
}

// issueCommand is what an issuer writes that a PKI does not: the CHUID, the
// Security Object and the biometrics are piv-pki's, which enrolls a card
// from a PKI of its own.
func issueCommand() *cli.Command {
	return &cli.Command{
		Name:     "issue",
		Usage:    "write and sign what an issuer puts on a card: a secure messaging key's CVC",
		Commands: []*cli.Command{issueCVCCommand()},
	}
}

// publicKey is a public key that compares itself with another, as every
// public key of the standard library does.
type publicKey interface {
	Equal(other crypto.PublicKey) bool
}
