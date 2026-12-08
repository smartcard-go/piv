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
	"slices"
	"strings"
	"time"

	"github.com/smartcard-go/iso7816"
	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
)

var subjectFlag = &cli.StringFlag{
	Name:     "subject",
	Required: true,
	Usage:    "the subject, as RFC 4514 writes a name: `NAME` such as CN=A. Person,O=Agency,C=US",
}

func certRequestCommand() *cli.Command {
	return &cli.Command{
		Name:      "request",
		Usage:     "write a certificate signing request for the key in SLOT, signed by it: 9A, 9C or 9E",
		ArgsUsage: "SLOT",
		Description: slotHelp + " The key's public key is its certificate's, or --public's, such as " +
			"piv key generate wrote.",
		Arguments:     []cli.Argument{&cli.StringArg{Name: "slot"}},
		ShellComplete: completeArgs(signingSlots),
		Flags:         []cli.Flag{subjectFlag, publicFlag, outFlag},
		Action:        certRequest,
	}
}

func certSelfSignCommand() *cli.Command {
	return &cli.Command{
		Name:      "selfsign",
		Usage:     "make a certificate for the key in SLOT, signed by it, and put it in SLOT: 9A, 9C or 9E",
		ArgsUsage: "SLOT",
		Description: slotHelp + " The key's public key is --public's, or its present certificate's. Putting " +
			"the certificate wants the management key, read, in hex, from PIV_MANAGEMENT_KEY or asked for.",
		Arguments:     []cli.Argument{&cli.StringArg{Name: "slot"}},
		ShellComplete: completeArgs(signingSlots),
		Flags: append([]cli.Flag{
			subjectFlag, publicFlag, forceFlag,
			&cli.IntFlag{Name: "days", Value: 365, Usage: "how many `DAYS` it is valid for"},
		}, administrationFlags...),
		Action: certSelfSign,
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
		der, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: subject}, key.Signer(ctx, prompt.option()))
		return err
	})
	if err != nil {
		return prompt.explain(err)
	}
	return output(cmd, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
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
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      subject,
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.AddDate(0, 0, cmd.Int("days")),
		KeyUsage:     x509.KeyUsageDigitalSignature,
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
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key.Signer(ctx, prompt.option()))
		if err != nil {
			return prompt.explain(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		if err := c.PutCertificate(ctx, slot, cert); err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.Root().Writer, "%v: %s, until %s\n", slot, cert.Subject, cert.NotAfter.Format(time.DateOnly))
		return err
	})
	return err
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
	case errors.Is(err, iso7816.ErrFileNotFound):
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
