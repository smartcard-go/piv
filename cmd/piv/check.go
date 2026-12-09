package main

import (
	"context"
	"crypto/ecdh"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"uuid"

	"github.com/smartcard-go/iso7816/tlv"
	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
)

func checkCommand() *cli.Command {
	return &cli.Command{
		Name:  "check",
		Usage: "check that the card is genuine",
		Description: "Each check validates the certificates it meets against --roots, with --intermediates. " +
			"--crl or --fetch-crls checks the path for revoked certificates too.",
		Commands: []*cli.Command{{
			Name:  "card",
			Usage: "authenticate the card: have it prove it holds a key its issuer certified",
			Description: "By default PKI-AUTH, FIPS 201-3 §6.2.3.1: the card signs a random challenge with the " +
				"PIV authentication key, 9A, which needs the PIN. --cak is PKI-CAK, with the card authentication " +
				"key, 9E, and --sm is SM-AUTH, with the secure messaging key, whose CVC is checked against the " +
				"Secure Messaging Certificate Signer; neither needs the PIN. Each validates a certificate against " +
				"--roots. --sym is SYM-CAK, which FIPS 201-3 deprecates: the card encrypts a challenge with its " +
				"symmetric card authentication key, which you hold too, read in hex from PIV_CARD_AUTH_KEY or " +
				"asked for; no certificate is involved.",
			Flags: slices.Concat(trustFlags(false), []cli.Flag{
				&cli.BoolFlag{Name: "cak", Usage: "PKI-CAK: the card authentication key, 9E, which needs no PIN"},
				&cli.BoolFlag{Name: "sm", Usage: "SM-AUTH: the secure messaging key, which needs no PIN; shows the card's CVC"},
				&cli.BoolFlag{Name: "sym", Usage: "SYM-CAK, deprecated: the symmetric card authentication key, 9E, which you hold"},
				&cli.StringFlag{
					Name:  "sym-algorithm",
					Usage: "the symmetric key's `ALGORITHM`, with --sym: " + names(administrationAlgorithms) + "; by default, the one its length says",
				},
			}, revocationFlags()),
			Action: cardAuthenticate,
		}, {
			Name:  "signatures",
			Usage: "check the issuer's signatures: the CHUID's, the Security Object's, and each biometric's",
			Description: "The Security Object's hashes are checked against the objects they hash, and each " +
				"biometric record's signature against the CHUID's signer, SP 800-76-2 §9.3. Those objects are " +
				"guarded by the PIN, which is asked for, or read from PIV_PIN.",
			Flags:  append(trustFlags(true), revocationFlags()...),
			Action: checkSignatures,
		}},
	}
}

// checkedJSON is an object whose signature check signatures checked.
type checkedJSON struct {
	signatureJSON

	Object  string   `json:"object"`
	Present bool     `json:"present"`
	Hashes  []string `json:"hashes,omitempty"` // the objects the Security Object's hashes matched
}

func (c *checkedJSON) String() string {
	switch {
	case !c.Present:
		return "none"
	case c.Valid && len(c.Hashes) > 0:
		return c.signatureJSON.String() + "; hashes match " + strings.Join(c.Hashes, ", ")
	}
	return c.signatureJSON.String()
}

func checkSignatures(ctx context.Context, cmd *cli.Command) error {
	verify, err := verifyOptions(cmd)
	if err != nil {
		return err
	}
	var prompt pinPrompt
	var chains [][]*x509.Certificate
	var results []*checkedJSON
	var failed error
	check := func(object string, present bool, signer *x509.Certificate, err error) *checkedJSON {
		r := &checkedJSON{Object: object, Present: present}
		switch {
		case err != nil:
			r.Error, failed = err.Error(), errors.Join(failed, err)
		case present:
			r.Valid, r.Signer = true, signer.Subject.String()
		}
		results = append(results, r)
		return r
	}
	err = onCard(ctx, cmd, func(c *piv.Card) error {
		chuid, err := c.CHUID(ctx)
		if errors.Is(err, piv.ErrNotFound) {
			return explained{msg: "the card holds no CHUID, whose signer signs the rest", err: err}
		}
		if err != nil {
			return fmt.Errorf("the CHUID: %w", err)
		}
		signer, cs, err := chuid.VerifySignature(verify)
		chains = cs
		if err != nil {
			return err // the other signatures are the CHUID signer's
		}
		check("CHUID", true, signer, nil)
		if err := verifyPrimary(ctx, c, &prompt); err != nil {
			return prompt.explain(err)
		}
		if _, err := c.Get[piv.SecurityObject](ctx); errors.Is(err, piv.ErrNotFound) {
			check("Security Object", false, nil, nil)
		} else {
			hashed, err := c.VerifySecurityObject(ctx, verify)
			r := check("Security Object", true, signer, err)
			for _, t := range hashed {
				r.Hashes = append(r.Hashes, objectName(t))
			}
		}
		for _, m := range modalities {
			raw, err := m.read(ctx, c)
			switch {
			case errors.Is(err, piv.ErrNotFound):
				check(m.name, false, nil, nil)
				continue
			case err != nil:
				return err
			}
			s, err := m.verify(raw, *chuid, verify)
			check(m.name, true, s, err)
		}
		return report(cmd, results, func(w io.Writer) error {
			s := newSheet(w)
			s.header("object", "signature")
			for _, r := range results {
				s.row(r.Object, r.String())
			}
			return s.flush()
		})
	})
	if err != nil {
		return err
	}
	if failed != nil {
		return failed
	}
	return checkRevocation(ctx, cmd, chains)
}

func cardAuthenticate(ctx context.Context, cmd *cli.Command) error {
	if cmd.Bool("sym") {
		if cmd.Bool("cak") || cmd.Bool("sm") {
			return usage("--sym is a mechanism of its own, not with --cak or --sm")
		}
		return cardAuthenticateSymmetric(ctx, cmd)
	}
	if cmd.String("roots") == "" {
		return usage("--roots is needed, to validate the card's certificate; see %s --help", cmd.FullName())
	}
	verify, err := verifyOptions(cmd)
	if err != nil {
		return err
	}
	verify.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	if cmd.Bool("sm") {
		if cmd.Bool("cak") {
			return usage("--sm and --cak are different mechanisms")
		}
		verify.KeyUsages = nil // the content signer's purpose is checked apart
		return cardAuthenticateSM(ctx, cmd, verify)
	}
	slot, mechanism := piv.SlotAuthentication, "PKI-AUTH"
	if cmd.Bool("cak") {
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

// cardAuthenticateSymmetric is SYM-CAK, FIPS 201-3's deprecated mechanism:
// the card encrypts a challenge with the symmetric card authentication key,
// which the relying party holds too.
func cardAuthenticateSymmetric(ctx context.Context, cmd *cli.Command) error {
	key, err := hexKey("PIV_CARD_AUTH_KEY", "card authentication key")
	defer clear(key)
	if err != nil {
		return err
	}
	algs, err := symmetricAlgorithms("--sym-algorithm", cmd.String("sym-algorithm"), "card authentication key", key)
	if err != nil {
		return err
	}
	return onCard(ctx, cmd, func(c *piv.Card) error {
		alg, err := tryAlgorithms(algs, func(alg piv.Algorithm) error { return c.AuthenticateSymmetric(ctx, alg, key) })
		switch {
		case errors.Is(err, piv.ErrCardNotAuthenticated):
			return explained{msg: "SYM-CAK: the card's answer does not check out with that key", err: err}
		case errors.Is(err, piv.ErrIncorrectP1P2), errors.Is(err, piv.ErrIncorrectData):
			return explained{msg: "the card has no symmetric card authentication key of that algorithm; set --sym-algorithm", err: err}
		case err != nil:
			return err
		}
		_, err = fmt.Fprintf(cmd.Root().Writer, "SYM-CAK: the card holds the symmetric card authentication key (%v); FIPS 201-3 deprecates it\n", alg)
		return err
	})
}

// trustFlags are what a certificate's path is validated against: --roots,
// required where the command validates a certificate always, and
// --intermediates.
func trustFlags(required bool) []cli.Flag {
	return []cli.Flag{
		&cli.StringFlag{Name: "roots", Required: required, Usage: "the trust anchors, as PEM certificates in `FILE`"},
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
	if err := writeTree(out, nodes, verbose(cmd)); err != nil {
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
