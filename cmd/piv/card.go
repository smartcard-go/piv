package main

import (
	"context"
	"crypto/ecdh"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"uuid"

	"github.com/smartcard-go/iso7816/tlv"
	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
)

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
			Flags: slices.Concat(trustFlags(), []cli.Flag{
				&cli.BoolFlag{Name: "card", Usage: "PKI-CAK with the card authentication key, which needs no PIN"},
				&cli.BoolFlag{Name: "sm", Usage: "SM-AUTH with the secure messaging key, which needs no PIN, and shows the card's CVC"},
			}, revocationFlags()),
			Action: cardAuthenticate,
		}, {
			Name:  "verify",
			Usage: "check the issuer's signatures: the CHUID's, and the Security Object's over the objects it hashes",
			Description: "The CHUID's content signing certificate is validated against --roots. The Security " +
				"Object hashes objects the PIN guards, so the PIN is asked for, or read from PIV_PIN.",
			Flags:  append(trustFlags(), revocationFlags()...),
			Action: cardVerify,
		}},
	}
}

func cardVerify(ctx context.Context, cmd *cli.Command) error {
	verify, err := verifyOptions(cmd)
	if err != nil {
		return err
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
		if _, err := c.Get[piv.SecurityObject](ctx); errors.Is(err, piv.ErrNotFound) {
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

func cardAuthenticate(ctx context.Context, cmd *cli.Command) error {
	verify, err := verifyOptions(cmd)
	if err != nil {
		return err
	}
	verify.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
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
		c.SetPINPrompt(prompt.ask)
		cert, cs, err := c.Authenticate(ctx, slot, verify)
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

// trustFlags are what a certificate's path is validated against: --roots,
// required, and --intermediates.
func trustFlags() []cli.Flag {
	return []cli.Flag{
		&cli.StringFlag{Name: "roots", Required: true, Usage: "the trust anchors, as PEM certificates in `FILE`"},
		&cli.StringFlag{Name: "intermediates", Usage: "intermediate CA certificates, as PEM in `FILE`"},
	}
}

// verifyOptions are the x509.VerifyOptions trustFlags give.
func verifyOptions(cmd *cli.Command) (x509.VerifyOptions, error) {
	roots, err := certPool(cmd.String("roots"))
	if err != nil {
		return x509.VerifyOptions{}, err
	}
	verify := x509.VerifyOptions{Roots: roots}
	if path := cmd.String("intermediates"); path != "" {
		if verify.Intermediates, err = certPool(path); err != nil {
			return x509.VerifyOptions{}, err
		}
	}
	return verify, nil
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

// cardAuthenticateSM is SM-AUTH, FIPS 201-3 §6.2.3.3: key establishment,
// the card's CVC and its signer verified against the roots.
func cardAuthenticateSM(ctx context.Context, cmd *cli.Command, verify x509.VerifyOptions) error {
	r, err := pickReader(ctx, cmd)
	if err != nil {
		return err
	}
	s, err := withCard(ctx, cmd, r, func(c *piv.Card) (*piv.SecureSession, error) {
		return c.SecureMessaging(ctx, &piv.SecureMessagingOptions{Verify: verify})
	})
	if err != nil {
		return err
	}
	out := cmd.Root().Writer
	if _, err := fmt.Fprintf(out, "SM-AUTH: the card holds the secure messaging key its CVC vouches for, under %s, issued by %s\n",
		s.Signer.Subject, s.Signer.Issuer); err != nil {
		return err
	}
	nodes := []node{leaf("card UUID", s.CardUUID().String()+" (the CVC's subject: names the card)"), describeCVC("card's CVC", s.CVC)}
	if s.Intermediate != nil {
		nodes = append(nodes, describeCVC("intermediate CVC", s.Intermediate))
	}
	if err := writeTree(out, nodes); err != nil {
		return err
	}
	return checkRevocation(ctx, cmd, s.Chains)
}

// describeCVC breaks a card verifiable certificate down, SP 800-73-5 part 2
// tables 19 and 20.
func describeCVC(label string, c *piv.CVC) node {
	role := fmt.Sprintf("%02X", c.Role)
	switch c.Role {
	case piv.CVCRoleCard:
		role += ": the card's secure messaging key, CICC (table 19)"
	case piv.CVCRoleRoot:
		role += ": an intermediate CVC, whose key signs CICC (table 20)"
	}
	subject := hexOf(c.SubjectID)
	if c.Role == piv.CVCRoleCard && len(c.SubjectID) == 16 {
		subject = uuid.UUID(c.SubjectID).String() + " (the Card UUID)"
	} else if c.Role == piv.CVCRoleRoot {
		subject += " (the leftmost 8 bytes of SHA-1 of its key)"
	}
	curve := "P-256, cipher suite 2"
	if c.PublicKey.Curve() == ecdh.P384() {
		curve = "P-384, cipher suite 7"
	}
	return node{label: label, value: fmt.Sprintf("%d bytes", len(c.Raw)), children: []node{
		leaf("profile", "80"),
		leaf("issuer", hexOf(c.IssuerID[:])+" (its signer's: a subjectKeyIdentifier's first 8 bytes, or an intermediate CVC's subject)"),
		leaf("subject", subject),
		{label: "public key", value: "ECDH " + curve, children: []node{leaf("point", hexOf(c.PublicKey.Bytes()))}},
		leaf("role", role),
		{label: "signature", value: oidName(c.SignatureAlgorithm), children: []node{leaf("value", hexOf(c.Signature))}},
	}}
}

// describeIntermediateCVC is the Secure Messaging Certificate Signer's
// intermediate CVC, its 7F21 value as the object holds it.
func describeIntermediateCVC(value []byte, signer *x509.Certificate) node {
	if len(value) == 0 {
		return leaf("intermediate CVC", "none: the certificate's key signs the card's CVC")
	}
	c, err := piv.ParseCVC(tlv.Append(nil, 0x7F21, value))
	if err != nil {
		return leaf("intermediate CVC", fmt.Sprintf("%d bytes: %s", len(value), reason(err)))
	}
	n := describeCVC("intermediate CVC", c)
	check := "verifies with the content signing certificate's key"
	if signer == nil {
		check = "not checked: no certificate"
	} else if err := c.CheckSignatureFrom(signer.PublicKey); err != nil {
		check = reason(err)
	}
	n.children = append(n.children, leaf("checked", check))
	return n
}
