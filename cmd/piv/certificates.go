package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
)

func certCommand() *cli.Command {
	return &cli.Command{
		Name:    "certificates",
		Aliases: []string{"certs", "cert"},
		Usage:   "the certificate in each slot",
		Description: slotHelp + " Importing, deleting and self-signing write to the card, which needs the " +
			"administration key, read in hex from PIV_ADMIN_KEY or asked for.",
		Commands: []*cli.Command{
			{
				Name:          "show",
				Usage:         "show the certificate in SLOT: subject, issuer, validity, key, usages, policies, names",
				ArgsUsage:     "SLOT",
				Arguments:     []cli.Argument{&cli.StringArg{Name: "slot"}},
				ShellComplete: completeArgs(slots),
				Action: func(ctx context.Context, cmd *cli.Command) error {
					s, err := slotArg(cmd)
					if err != nil {
						return err
					}
					return showCertificateObject(ctx, cmd, s)
				},
			},
			{
				Name:          "export",
				Usage:         "write the certificate in SLOT, as PEM or DER",
				ArgsUsage:     "SLOT",
				Arguments:     []cli.Argument{&cli.StringArg{Name: "slot"}},
				ShellComplete: completeArgs(slots),
				Flags:         []cli.Flag{derFlag(), outFlag()},
				Action:        cert,
			},
			{
				Name:          "import",
				Usage:         "put the PEM or DER certificate in FILE in SLOT",
				ArgsUsage:     "SLOT FILE",
				Arguments:     []cli.Argument{&cli.StringArg{Name: "slot"}, &cli.StringArg{Name: "file"}},
				ShellComplete: completeArgs(slots, files),
				Flags: append([]cli.Flag{
					compressFlag(),
					forceFlag(),
				}, administrationFlags()...),
				Action: certPut,
			},
			{
				Name:          "delete",
				Usage:         "delete the certificate in SLOT",
				ArgsUsage:     "SLOT",
				Arguments:     []cli.Argument{&cli.StringArg{Name: "slot"}},
				ShellComplete: completeArgs(slots),
				Flags:         append([]cli.Flag{forceFlag()}, administrationFlags()...),
				Action:        certDelete,
			},
			certRequestCommand(),
			certSelfSignCommand(),
		},
	}
}

func cert(ctx context.Context, cmd *cli.Command) error {
	slot, err := slotArg(cmd)
	if err != nil {
		return err
	}
	var der []byte
	err = onCard(ctx, cmd, func(c *piv.Card) error {
		cert, err := c.Certificate(ctx, slot)
		if errors.Is(err, piv.ErrNotFound) {
			return explained{msg: fmt.Sprintf("slot %v holds no certificate", slot), err: err}
		}
		if err != nil {
			return err
		}
		if asJSON(cmd) {
			return report(cmd, certificateOf(c, slot, cert, true), nil)
		}
		der = cert.Raw
		return nil
	})
	if err != nil || der == nil {
		return err
	}
	return outputEncoded(cmd, "CERTIFICATE", der)
}

func certPut(ctx context.Context, cmd *cli.Command) error {
	slot, err := slotArg(cmd)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(cmd.StringArg("file"))
	if err != nil {
		return err
	}
	if block, _ := pem.Decode(b); block != nil && block.Type == "CERTIFICATE" {
		b = block.Bytes
	}
	cert, err := x509.ParseCertificate(b)
	if err != nil {
		return err
	}
	return administered(ctx, cmd, func(c *piv.Card) error {
		if err := confirmReplace(ctx, cmd, c, slot, "replace it"); err != nil {
			return err
		}
		if err := putCertificate(ctx, cmd, c, slot, cert); err != nil {
			return err
		}
		_, err := fmt.Fprintf(cmd.Root().Writer, "%v: %s\n", slot, cert.Subject)
		return err
	})
}

func certDelete(ctx context.Context, cmd *cli.Command) error {
	slot, err := slotArg(cmd)
	if err != nil {
		return err
	}
	return administered(ctx, cmd, func(c *piv.Card) error {
		cert, err := c.Certificate(ctx, slot)
		if err != nil {
			return err // an empty slot has nothing to delete
		}
		if err := confirm(cmd, fmt.Sprintf("delete the certificate for %s in slot %v?", cert.Subject, slot)); err != nil {
			return err
		}
		return c.DeleteCertificate(ctx, slot)
	})
}

func certRequestCommand() *cli.Command {
	return &cli.Command{
		Name:      "request",
		Usage:     "write a certificate signing request for the key in SLOT, signed by it",
		ArgsUsage: "SLOT",
		Description: "The key's public key is its certificate's, or --public's, such as " +
			"piv keys generate wrote.",
		Arguments:     []cli.Argument{&cli.StringArg{Name: "slot"}},
		ShellComplete: completeArgs(signingSlots),
		Flags:         []cli.Flag{subjectFlag(true), publicFlag(), outFlag()},
		Action:        certRequest,
	}
}

func certRequest(ctx context.Context, cmd *cli.Command) error {
	slot, err := slotArg(cmd)
	if err != nil {
		return err
	}
	subject, err := parseName(cmd.String("subject"))
	if err != nil {
		return err
	}
	public, err := publicArg(cmd)
	if err != nil {
		return err
	}
	var prompt pinPrompt
	var der []byte
	err = onCard(ctx, cmd, func(c *piv.Card) error {
		key, err := keyOf(ctx, c, slot, public)
		if err != nil {
			return err
		}
		c.SetPINPrompt(prompt.ask)
		der, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: subject}, key.Signer(ctx))
		return err
	})
	if err != nil {
		return prompt.explain(err)
	}
	return output(cmd, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// compressFlag has a command write a certificate compressed.
func compressFlag() cli.Flag {
	return &cli.BoolFlag{Name: "compress", Usage: "compress the certificate with gzip, for one too large for the card"}
}

// putCertificate puts cert in slot, compressed where --compress asks.
func putCertificate(ctx context.Context, cmd *cli.Command, c *piv.Card, slot piv.Slot, cert *x509.Certificate) error {
	if cmd.Bool("compress") {
		return c.PutCompressedCertificate(ctx, slot, cert)
	}
	return c.PutCertificate(ctx, slot, cert)
}

func certSelfSignCommand() *cli.Command {
	return &cli.Command{
		Name:          "selfsign",
		Usage:         "make a certificate for the key in SLOT, signed by it, and put it in SLOT",
		ArgsUsage:     "SLOT",
		Description:   "The key's public key is --public's, or its present certificate's.",
		Arguments:     []cli.Argument{&cli.StringArg{Name: "slot"}},
		ShellComplete: completeArgs(signingSlots),
		Flags: append([]cli.Flag{
			subjectFlag(true), publicFlag(), forceFlag(), compressFlag(),
			&cli.IntFlag{Name: "days", Value: 365, Usage: "how many `DAYS` it is valid for"},
		}, administrationFlags()...),
		Action: certSelfSign,
	}
}

func certSelfSign(ctx context.Context, cmd *cli.Command) error {
	slot, err := slotArg(cmd)
	if err != nil {
		return err
	}
	subject, err := parseName(cmd.String("subject"))
	if err != nil {
		return err
	}
	if cmd.Int("days") < 1 {
		return usage("--days %d: at least 1", cmd.Int("days"))
	}
	public, err := publicArg(cmd)
	if err != nil {
		return err
	}
	var prompt pinPrompt
	err = administered(ctx, cmd, func(c *piv.Card) error {
		if err := confirmReplace(ctx, cmd, c, slot, "replace the certificate"); err != nil {
			return err
		}
		key, err := keyOf(ctx, c, slot, public)
		if err != nil {
			return err
		}
		c.SetPINPrompt(prompt.ask)
		cert, err := selfSigned(ctx, key, &subject, cmd.Int("days"))
		if err != nil {
			return prompt.explain(err)
		}
		if err := putCertificate(ctx, cmd, c, slot, cert); err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.Root().Writer, "%v: %s, until %s\n", slot, cert.Subject, cert.NotAfter.Format(time.DateOnly))
		return err
	})
	return err
}

// selfSigned is a certificate for key, signed by it, with subject, valid for
// days.
func selfSigned(ctx context.Context, key *piv.Key, subject *pkix.Name, days int) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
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

// subjectFlag names a certificate's subject: required where the command
// always makes one.
func subjectFlag(required bool) cli.Flag {
	return &cli.StringFlag{
		Name:     "subject",
		Required: required,
		Usage:    "the subject, as RFC 4514 writes a name: `NAME` such as CN=A. Person,O=Agency,C=US",
	}
}

// publicArg is the public key --public names, or nil where there is none:
// the slot's certificate's is used.
func publicArg(cmd *cli.Command) (crypto.PublicKey, error) {
	path := cmd.String("public")
	if path == "" {
		return nil, nil //nolint:nilnil // no --public is no key, and no failure
	}
	return readPublicKey(path)
}

// confirmReplace asks before what replaces slot's certificate, or the key it
// certifies, where the slot holds one: the sign of a key in use.
func confirmReplace(ctx context.Context, cmd *cli.Command, c *piv.Card, slot piv.Slot, what string) error {
	cert, err := c.Certificate(ctx, slot)
	switch {
	case errors.Is(err, piv.ErrNotFound):
		return nil
	case err != nil:
		return err
	}
	return confirm(cmd, fmt.Sprintf("slot %v holds a certificate for %s: %s?", slot, cert.Subject, what))
}

// The attribute types a subject may name, RFC 4514 §3 and RFC 4519.
var nameAttributes = map[string]asn1.ObjectIdentifier{
	"CN":           {2, 5, 4, 3},
	"SERIALNUMBER": {2, 5, 4, 5},
	"C":            {2, 5, 4, 6},
	"L":            {2, 5, 4, 7},
	"ST":           {2, 5, 4, 8},
	"STREET":       {2, 5, 4, 9},
	"O":            {2, 5, 4, 10},
	"OU":           {2, 5, 4, 11},
	"DC":           {0, 9, 2342, 19200300, 100, 1, 25},
	"UID":          {0, 9, 2342, 19200300, 100, 1, 1},
}

// parseName reads a distinguished name as RFC 4514 writes it: attributes,
// most specific first, separated by commas, with \ escaping a comma or
// backslash in a value.
func parseName(s string) (pkix.Name, error) {
	if strings.HasPrefix(s, "-") { // a flag taken for the name, as in --subject --compress
		return pkix.Name{}, usage("--subject needs a NAME, such as \"CN=A. Person\", not %q", s)
	}
	var parts []string
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			i++
			b.WriteByte(s[i])
		case s[i] == ',':
			parts = append(parts, b.String())
			b.Reset()
		default:
			b.WriteByte(s[i])
		}
	}
	parts = append(parts, b.String())
	var name pkix.Name
	for _, part := range slices.Backward(parts) { // RFC 4514 writes them in reverse
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		oid, known := nameAttributes[strings.ToUpper(strings.TrimSpace(k))]
		switch {
		case !ok || strings.TrimSpace(v) == "":
			return pkix.Name{}, usage("--subject %q: %q is not TYPE=VALUE", s, part)
		case !known:
			return pkix.Name{}, usage("--subject %q: an attribute type %q, not one of CN, O, OU, C, L, ST, STREET, SERIALNUMBER, DC, UID", s, k)
		}
		name.ExtraNames = append(name.ExtraNames, pkix.AttributeTypeAndValue{Type: oid, Value: strings.TrimSpace(v)})
	}
	return name, nil
}
