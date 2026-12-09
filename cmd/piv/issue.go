package main

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/smartcard-go/iso7816/tlv"
	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
)

// The flags of the signer of what an issuer writes: here, a card's secure
// messaging CVC.
func signerFlags() []cli.Flag {
	return []cli.Flag{
		&cli.StringFlag{Name: "signer-cert", Required: true, Usage: "the content signing certificate, PEM in `FILE`"},
		&cli.StringFlag{Name: "signer-key", Required: true, Usage: "its private key, PEM in `FILE`: PKCS #8, or an EC or RSA key"},
	}
}

// contentSigner is the signer the flags name.
type contentSigner struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func signerOf(cmd *cli.Command) (contentSigner, error) {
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
	return contentSigner{cert: cert, key: key}, nil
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
		Usage:    "make what an issuer puts on a card",
		Commands: []*cli.Command{issueCVCCommand()},
	}
}

// publicKey is a public key that compares itself with another, as every
// public key of the standard library does.
type publicKey interface {
	Equal(other crypto.PublicKey) bool
}

// issueCVCCommand makes the card's secure messaging CVC.
func issueCVCCommand() *cli.Command {
	return &cli.Command{
		Name:  "cvc",
		Usage: "write the CVC that vouches for the card's secure messaging key",
		Description: "SP 800-73-5 part 2 §4.1.5: the CVC is signed by the content signer. The key is --public-key's, or, with --generate, one the card makes in 04 for that cipher suite, which " +
			"needs the administration key (PIV_ADMIN_KEY). The CVC names the card by the CHUID's Card UUID. It is " +
			"written to --out or standard output: how it goes onto the card SP 800-73-5 leaves to the card's maker. " +
			"The signer is ECDSA, P-256 for cipher suite 2 and P-384 for 7; or, with --intermediate, an intermediate " +
			"CVC's key, given as --intermediate-key, which the content signer's RSA key signed.",
		Flags: append([]cli.Flag{
			&cli.StringFlag{Name: "public-key", Usage: "the card's secure messaging key, a PEM public key in `FILE`"},
			&cli.StringFlag{Name: "generate", Usage: "generate the key on the card for cipher suite `SUITE`: cs2 or cs7"},
			&cli.StringFlag{Name: "intermediate", Usage: "the intermediate CVC that signs it, in `FILE`, as the Secure Messaging Certificate Signer holds it"},
			&cli.StringFlag{Name: "intermediate-key", Usage: "the intermediate CVC's private key, PEM in `FILE`"},
			&cli.StringFlag{Name: "out", Usage: "write the CVC to `FILE`"},
		}, append(signerFlags(), administrationFlags()...)...),
		Action: issueCVC,
	}
}

func issueCVC(ctx context.Context, cmd *cli.Command) error {
	signer, err := signerOf(cmd)
	if err != nil {
		return err
	}
	var pub *ecdh.PublicKey
	switch {
	case cmd.String("generate") != "" && cmd.String("public-key") != "":
		return usage("--generate and --public-key name different keys")
	case cmd.String("public-key") != "":
		if pub, err = readECDHPublicKey(cmd.String("public-key")); err != nil {
			return err
		}
	case cmd.String("generate") == "":
		return usage("the key: --public-key FILE, or --generate cs2|cs7")
	}
	issuerID, sign, err := cvcSigner(cmd, signer)
	if err != nil {
		return err
	}
	var raw []byte
	err = onCard(ctx, cmd, func(c *piv.Card) error {
		chuid, err := c.CHUID(ctx)
		if errors.Is(err, piv.ErrNotFound) {
			return explained{msg: "the card holds no CHUID, whose Card UUID the CVC names", err: err}
		}
		if err != nil {
			return fmt.Errorf("the CHUID, whose Card UUID the CVC names: %w", err)
		}
		if pub == nil {
			if pub, err = generateSecureMessagingKey(ctx, cmd, c); err != nil {
				return err
			}
		}
		cvc, err := piv.NewCVC(&piv.CVC{IssuerID: issuerID, SubjectID: chuid.CardUUID[:], PublicKey: pub, Role: piv.CVCRoleCard}, sign)
		if err != nil {
			return err
		}
		raw = cvc.Raw
		return nil
	})
	if err != nil {
		return err
	}
	return outputBinary(cmd, raw)
}

// cvcSigner is the key that signs the card's CVC, and the issuer it names:
// the content signer's, or the intermediate CVC's that it signed.
func cvcSigner(cmd *cli.Command, signer contentSigner) ([8]byte, crypto.Signer, error) {
	issuerID, err := piv.IssuerID(signer.cert.SubjectKeyId)
	if err != nil {
		return issuerID, nil, explained{msg: "--signer-cert has no subjectKeyIdentifier of 8 bytes or more, which a CVC names its issuer by", err: err}
	}
	path := cmd.String("intermediate")
	if path == "" {
		return issuerID, signer.key, nil
	}
	value, err := os.ReadFile(path)
	if err != nil {
		return issuerID, nil, err
	}
	inter, err := piv.ParseCVC(value) // a whole CVC, or its 7F21 value as the signer object holds it
	if err != nil {
		if inter, err = piv.ParseCVC(tlv.Append(nil, 0x7F21, value)); err != nil {
			return issuerID, nil, err
		}
	}
	if err := inter.CheckSignatureFrom(signer.cert.PublicKey); err != nil {
		return issuerID, nil, explained{msg: "--intermediate is not signed by --signer-cert's key", err: err}
	}
	key, err := readPrivateKey(cmd.String("intermediate-key"))
	if err != nil {
		return issuerID, nil, usage("--intermediate-key: %v", err)
	}
	return [8]byte(inter.SubjectID), key, nil
}

// generateSecureMessagingKey makes the card's secure messaging key for the
// suite --generate names, as the administrator.
func generateSecureMessagingKey(ctx context.Context, cmd *cli.Command, c *piv.Card) (*ecdh.PublicKey, error) {
	suite := cmd.String("generate")
	alg, ok := map[string]piv.Algorithm{"cs2": piv.CipherSuite2, "cs7": piv.CipherSuite7}[strings.ToLower(suite)]
	if !ok {
		return nil, usage("--generate %q: cs2 or cs7", suite)
	}
	key, err := administrationKey()
	defer clear(key)
	if err != nil {
		return nil, err
	}
	if _, err := administer(ctx, cmd, c, key, false); err != nil {
		return nil, err
	}
	return c.GenerateSecureMessagingKey(ctx, alg)
}
