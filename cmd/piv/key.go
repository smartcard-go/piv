package main

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"
	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
)

// hashes are the hashes --hash names.
var hashes = map[string]crypto.Hash{
	"sha256":   crypto.SHA256,
	"sha384":   crypto.SHA384,
	"sha512":   crypto.SHA512,
	"sha3-256": crypto.SHA3_256,
	"sha3-384": crypto.SHA3_384,
	"sha3-512": crypto.SHA3_512,
}

func hashNames() string {
	names := make([]string, 0, len(hashes))
	for n := range hashes {
		names = append(names, n)
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}

// The flags several commands share. Each command gets flags of its own, made
// by these functions: urfave/cli keeps whether a flag was set in the flag
// itself, and a flag shared between commands, or between apps, would carry
// it from one run to the next.

func publicFlag() cli.Flag {
	return &cli.StringFlag{
		Name:  "public",
		Usage: "the key's public key or certificate, as PEM in `FILE`, for a slot without a certificate",
	}
}

func outFlag() cli.Flag {
	return &cli.StringFlag{
		Name:  "out",
		Usage: "write to `FILE` rather than to standard output",
	}
}

func hashFlag() cli.Flag {
	return &cli.StringFlag{
		Name:  "hash",
		Value: "sha256",
		Usage: "the `HASH`: " + hashNames(),
	}
}

const slotHelp = "SLOT is a key reference in hex, such as 9c, or a name: authentication, " +
	"signature, key-management, card-authentication, or retired-1 to retired-20. " +
	"A PIN the key needs is asked for without echo, or read from PIV_PIN."

func keyCommand() *cli.Command {
	return &cli.Command{
		Name:  "key",
		Usage: "the key in a slot: generate, public, sign, verify, decrypt and agree",
		Commands: []*cli.Command{
			keyGenerateCommand(),
			keyPublicCommand(),
			keyVerifyCommand(),
			{
				Name:      "sign",
				Usage:     "sign FILE, or standard input, with the key in SLOT: 9A, 9C or 9E",
				ArgsUsage: "SLOT [FILE]",
				Description: slotHelp + " The data is hashed with --hash, then signed: ECDSA as ASN.1 " +
					"DER, RSA as PKCS #1 v1.5 or, with --pss, PSS with a salt the hash's size.",
				Arguments:     []cli.Argument{&cli.StringArg{Name: "slot"}, &cli.StringArg{Name: "file"}},
				ShellComplete: completeArgs(signingSlots, files),
				Flags:         []cli.Flag{hashFlag(), &cli.BoolFlag{Name: "pss", Usage: "sign with RSA PSS"}, publicFlag(), outFlag()},
				Action:        keySign,
			},
			{
				Name:      "decrypt",
				Usage:     "decrypt FILE, or standard input, with the RSA key in SLOT: 9D or 82 to 95",
				ArgsUsage: "SLOT [FILE]",
				Description: slotHelp + " The ciphertext is PKCS #1 v1.5 or, with --oaep, OAEP with " +
					"--hash for both the label and MGF1.",
				Arguments:     []cli.Argument{&cli.StringArg{Name: "slot"}, &cli.StringArg{Name: "file"}},
				ShellComplete: completeArgs(establishingSlots, files),
				Flags:         []cli.Flag{&cli.BoolFlag{Name: "oaep", Usage: "decrypt RSA OAEP"}, hashFlag(), publicFlag(), outFlag()},
				Action:        keyDecrypt,
			},
			{
				Name:      "agree",
				Usage:     "the ECDH shared secret of the ECC key in SLOT, 9D or 82 to 95, and PEER's public key",
				ArgsUsage: "SLOT PEER",
				Description: slotHelp + " PEER is a PEM public key or certificate. The shared secret, " +
					"the X coordinate of SP 800-56A's ECC CDH, is written in hex.",
				Arguments:     []cli.Argument{&cli.StringArg{Name: "slot"}, &cli.StringArg{Name: "peer"}},
				ShellComplete: completeArgs(establishingSlots, files),
				Flags:         []cli.Flag{publicFlag(), outFlag()},
				Action:        keyAgree,
			},
		},
	}
}

func keySign(ctx context.Context, cmd *cli.Command) error {
	h, ok := hashes[cmd.String("hash")]
	if !ok {
		return usage("--hash %q: one of %s", cmd.String("hash"), hashNames())
	}
	data, err := input(cmd)
	if err != nil {
		return err
	}
	hh := h.New()
	hh.Write(data)
	digest := hh.Sum(nil)

	var opts crypto.SignerOpts = h
	if cmd.Bool("pss") {
		opts = &rsa.PSSOptions{Hash: h, SaltLength: rsa.PSSSaltLengthEqualsHash}
	}
	return useKey(ctx, cmd, true, func(k *piv.Key, o piv.Option) ([]byte, error) {
		return k.Sign(ctx, digest, opts, o)
	})
}

func keyDecrypt(ctx context.Context, cmd *cli.Command) error {
	h, ok := hashes[cmd.String("hash")]
	if !ok {
		return usage("--hash %q: one of %s", cmd.String("hash"), hashNames())
	}
	ciphertext, err := input(cmd)
	if err != nil {
		return err
	}
	var opts crypto.DecrypterOpts
	if cmd.Bool("oaep") {
		opts = &rsa.OAEPOptions{Hash: h}
	}
	return useKey(ctx, cmd, true, func(k *piv.Key, o piv.Option) ([]byte, error) {
		return k.Decrypt(ctx, ciphertext, opts, o)
	})
}

func keyAgree(ctx context.Context, cmd *cli.Command) error {
	public, err := readPublicKey(cmd.StringArg("peer"))
	if err != nil {
		return err
	}
	peer, err := ecdhKey(public)
	if err != nil {
		return err
	}
	return useKey(ctx, cmd, false, func(k *piv.Key, o piv.Option) ([]byte, error) {
		z, err := k.ECDH(ctx, peer, o)
		if err != nil {
			return nil, err
		}
		defer clear(z)
		return []byte(hex.EncodeToString(z) + "\n"), nil
	})
}

// ecdhPublicKey is a public key crypto/ecdh can have, as an
// *ecdsa.PublicKey is.
type ecdhPublicKey interface {
	ECDH() (*ecdh.PublicKey, error)
}

// ecdhKey is public as crypto/ecdh has it.
func ecdhKey(public crypto.PublicKey) (*ecdh.PublicKey, error) {
	k, ok := public.(ecdhPublicKey)
	if !ok {
		return nil, fmt.Errorf("the peer's key is %T, not an ECC key", public)
	}
	return k.ECDH()
}

// useKey runs fn with the key in the command's slot, asking for the PIN where
// the card wants it, and writes what fn returns to --out or standard output.
func useKey(ctx context.Context, cmd *cli.Command, binaryOut bool, fn func(*piv.Key, piv.Option) ([]byte, error)) error {
	slot, err := slotArg(cmd)
	if err != nil {
		return err
	}
	var public crypto.PublicKey
	if path := cmd.String("public"); path != "" {
		var err error
		if public, err = readPublicKey(path); err != nil {
			return err
		}
	}
	r, err := pickReader(ctx, cmd)
	if err != nil {
		return err
	}
	var prompt pinPrompt
	out, err := withCard(ctx, cmd, r, func(c *piv.Card) ([]byte, error) {
		key, err := keyOf(ctx, c, slot, public)
		if err != nil {
			return nil, err
		}
		return fn(key, prompt.option())
	})
	defer clear(out)
	if err != nil {
		return prompt.explain(err)
	}
	if binaryOut {
		return outputBinary(cmd, out)
	}
	return output(cmd, out)
}

// pinPrompt asks for the PIN a key wants, and says what a failure means in
// that PIN's words.
type pinPrompt struct {
	ref   piv.Reference
	asked bool
}

func (p *pinPrompt) option() piv.Option {
	return piv.WithPIN(func(_ context.Context, ref piv.Reference) ([]byte, error) {
		p.ref, p.asked = ref, true
		return secret("PIV_PIN", fmt.Sprintf("%v: ", ref))
	})
}

func (p *pinPrompt) explain(err error) error {
	if p.asked {
		return explainPIN(p.ref, err)
	}
	return err
}

// keyOf is the key in slot, its public key public where given, else the
// slot's certificate's.
func keyOf(ctx context.Context, c *piv.Card, slot piv.Slot, public crypto.PublicKey) (*piv.Key, error) {
	if public != nil {
		return c.KeyFor(slot, public)
	}
	key, err := c.Key(ctx, slot)
	if err != nil {
		return nil, fmt.Errorf("the public key of %v, from its certificate: %w; give it with --public", slot, err)
	}
	return key, nil
}

// readPublicKey reads a PEM public key (PUBLIC KEY) or certificate
// (CERTIFICATE) from path.
func readPublicKey(path string) (crypto.PublicKey, error) {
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

// input is the FILE argument's content, or standard input's where there is
// none or it is -.
func input(cmd *cli.Command) ([]byte, error) {
	if path := cmd.StringArg("file"); path != "" && path != "-" {
		return os.ReadFile(path)
	}
	return io.ReadAll(cmd.Root().Reader)
}

func cardCommand() *cli.Command {
	return &cli.Command{
		Name:  "card",
		Usage: "authenticate the card, and check its issuer's signatures",
		Commands: []*cli.Command{{
			Name:  "authenticate",
			Usage: "authenticate the card with FIPS 201-3's PKI-AUTH (9A, with the PIN), PKI-CAK (9E, --card) or SM-AUTH (--sm)",
			Description: "The slot's certificate is validated against --roots, then the card signs a random " +
				"challenge that is checked with the certificate's public key. With --sm, the card establishes secure " +
				"messaging keys with its secure messaging key, whose CVC is checked against the Secure Messaging " +
				"Certificate Signer, which is validated against --roots. --crl or --fetch-crls checks the path for revoked certificates.",
			Flags: append([]cli.Flag{
				&cli.StringFlag{Name: "roots", Required: true, Usage: "the trust anchors, as PEM certificates in `FILE`"},
				&cli.StringFlag{Name: "intermediates", Usage: "intermediate CA certificates, as PEM in `FILE`"},
				&cli.BoolFlag{Name: "card", Usage: "PKI-CAK with the card authentication key, which needs no PIN"},
				&cli.BoolFlag{Name: "sm", Usage: "SM-AUTH with the secure messaging key, which needs no PIN, and shows the card's CVC"},
			}, revocationFlags()...),
			Action: cardAuthenticate,
		}, {
			Name:  "verify",
			Usage: "check the issuer's signatures: the CHUID's, and the Security Object's over the objects it hashes",
			Description: "The CHUID's content signing certificate is validated against --roots. The Security " +
				"Object hashes objects the PIN guards, so the PIN is asked for, or read from PIV_PIN.",
			Flags: append([]cli.Flag{
				&cli.StringFlag{Name: "roots", Required: true, Usage: "the trust anchors, as PEM certificates in `FILE`"},
				&cli.StringFlag{Name: "intermediates", Usage: "intermediate CA certificates, as PEM in `FILE`"},
			}, revocationFlags()...),
			Action: cardVerify,
		}},
	}
}

func cardVerify(ctx context.Context, cmd *cli.Command) error {
	roots, err := certPool(cmd.String("roots"))
	if err != nil {
		return err
	}
	verify := x509.VerifyOptions{Roots: roots}
	if path := cmd.String("intermediates"); path != "" {
		if verify.Intermediates, err = certPool(path); err != nil {
			return err
		}
	}
	var prompt pinPrompt
	var chains [][]*x509.Certificate
	err = onCard(ctx, cmd, func(c *piv.Card) error {
		chuid, err := c.CHUID(ctx)
		if err != nil {
			return fmt.Errorf("the CHUID: %w", err)
		}
		signer, cs, err := chuid.VerifySignature(verify)
		chains = cs
		if err != nil {
			return err
		}
		w := cmd.Root().Writer
		_, _ = fmt.Fprintf(w, "CHUID            signed by %s\n", signer.Subject)
		if _, err := c.Get[piv.SecurityObject](ctx); errors.Is(err, iso7816.ErrFileNotFound) {
			_, err = fmt.Fprintln(w, "Security Object  none")
			return err
		}
		if err := verifyPrimary(ctx, c, &prompt); err != nil {
			return prompt.explain(err)
		}
		checked, err := c.VerifySecurityObject(ctx, verify)
		if err != nil {
			return err
		}
		names := make([]string, 0, len(checked))
		for _, t := range checked {
			names = append(names, objectName(t))
		}
		_, err = fmt.Fprintf(w, "Security Object  signed by the same key; hashes match: %s\n", strings.Join(names, ", "))
		return err
	})
	if err != nil {
		return err
	}
	return checkRevocation(ctx, cmd, chains)
}

// objectName is the name the command gives the object tagged t, or its tag.
func objectName(t tlv.Tag) string {
	for name, tag := range objects {
		if tag == t {
			return name
		}
	}
	return t.String()
}

func cardAuthenticate(ctx context.Context, cmd *cli.Command) error {
	roots, err := certPool(cmd.String("roots"))
	if err != nil {
		return err
	}
	verify := x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}
	if path := cmd.String("intermediates"); path != "" {
		if verify.Intermediates, err = certPool(path); err != nil {
			return err
		}
	}
	if cmd.Bool("sm") {
		if cmd.Bool("card") {
			return usage("--sm and --card are different mechanisms")
		}
		verify.KeyUsages = nil // the content signer's purpose is checked apart
		return cardAuthenticateSM(ctx, cmd, verify)
	}
	slot, mechanism := piv.SlotAuthentication, "PKI-AUTH"
	if cmd.Bool("card") {
		slot, mechanism = piv.SlotCardAuthentication, "PKI-CAK"
	}
	r, err := pickReader(ctx, cmd)
	if err != nil {
		return err
	}
	var prompt pinPrompt
	var chains [][]*x509.Certificate
	cert, err := withCard(ctx, cmd, r, func(c *piv.Card) (*x509.Certificate, error) {
		cert, cs, err := c.Authenticate(ctx, slot, verify, prompt.option())
		chains = cs
		return cert, err
	})
	if err != nil {
		return prompt.explain(err)
	}
	if _, err = fmt.Fprintf(cmd.Root().Writer, "%s: the card holds the key of %s, issued by %s\n", mechanism, cert.Subject, cert.Issuer); err != nil {
		return err
	}
	return checkRevocation(ctx, cmd, chains)
}

// certPool reads the PEM certificates in path.
func certPool(path string) (*x509.CertPool, error) {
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
