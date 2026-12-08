package main

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"uuid"

	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/biometric"
)

// secureFlags are the global flags of secure messaging and the virtual
// contact interface.
var secureFlags = []cli.Flag{
	&cli.BoolFlag{
		Name:    "secure",
		Aliases: []string{"s"},
		Usage: "speak to the card under secure messaging, SP 800-73-5 part 2 §4: encrypted and MACed, its CVC " +
			"checked against the signer the card holds (piv card authenticate --sm checks that signer too)",
		Sources: cli.EnvVars("PIV_SECURE"),
	},
	&cli.BoolFlag{
		Name: "pair",
		Usage: "open the virtual contact interface: secure messaging, then the pairing code, read from " +
			"PIV_PAIRING_CODE or asked for; over it, a contactless card takes the PIN and the keys",
	},
	&cli.BoolFlag{
		Name:    "extended",
		Usage:   "send long commands as extended APDUs, not chained, for a card and reader that take them",
		Sources: cli.EnvVars("PIV_EXTENDED"),
	},
}

// secure is c under secure messaging, where --secure or --pair asks, and with
// the pairing code verified, where --pair does.
func secure(ctx context.Context, cmd *cli.Command, c *piv.Card) (*piv.Card, error) {
	root := cmd.Root()
	if !root.Bool("secure") && !root.Bool("pair") {
		return c, nil
	}
	s, err := c.SecureMessaging(ctx, piv.SecureMessagingOptions{SignerTrusted: true})
	if err != nil {
		return nil, explained{msg: "secure messaging: " + strings.TrimPrefix(explain(err), "piv: secure messaging: "), err: err}
	}
	if root.Bool("trace") {
		_, _ = fmt.Fprintf(root.ErrWriter, "# secure messaging with %v, cipher suite %s: what follows is encrypted\n",
			s.CardUUID(), suiteName(s.CVC.Suite()))
	}
	if root.Bool("pair") {
		code, err := secret("PIV_PAIRING_CODE", "pairing code: ")
		defer clear(code)
		if err != nil {
			return nil, err
		}
		if err := s.Verify(ctx, piv.PairingCodeReference, code); err != nil {
			msg := "the pairing code: " + explain(err)
			if errors.Is(err, iso7816.ErrAuthenticationFailed) {
				msg = "the pairing code is wrong: the virtual contact interface stays closed"
			}
			return nil, explained{msg: msg, err: err}
		}
	}
	return s.Card, nil
}

func suiteName(a piv.Algorithm) string {
	if a == piv.CipherSuite7 {
		return "7 (P-384, AES-256)"
	}
	return "2 (P-256, AES-128)"
}

// cardAuthenticateSM is SM-AUTH, FIPS 201-3 §6.2.3.3: key establishment,
// the card's CVC and its signer verified against the roots.
func cardAuthenticateSM(ctx context.Context, cmd *cli.Command, verify x509.VerifyOptions) error {
	r, err := pickReader(ctx, cmd)
	if err != nil {
		return err
	}
	s, err := withCard(ctx, cmd, r, func(c *piv.Card) (*piv.SecureSession, error) {
		return c.SecureMessaging(ctx, piv.SecureMessagingOptions{Verify: verify})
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
		return leaf("intermediate CVC", fmt.Sprintf("%d bytes: %s", len(value), strings.TrimPrefix(err.Error(), "piv: ")))
	}
	n := describeCVC("intermediate CVC", c)
	check := "verifies with the content signing certificate's key"
	if signer == nil {
		check = "not checked: no certificate"
	} else if err := c.CheckSignatureFrom(signer.PublicKey); err != nil {
		check = strings.TrimPrefix(err.Error(), "piv: ")
	}
	n.children = append(n.children, leaf("checked", check))
	return n
}

func occCommand() *cli.Command {
	finger := &cli.StringFlag{Name: "finger", Value: "primary", Usage: "the `FINGER`: primary (96) or secondary (97)"}
	return &cli.Command{
		Name:  "occ",
		Usage: "on-card comparison: the cardholder verified by a finger the card compares, SP 800-76-2 §5",
		Commands: []*cli.Command{{
			Name:   "status",
			Usage:  "show the fingers the card compares, the minutiae each takes, and the tries left",
			Action: occStatus,
		}, {
			Name:      "verify",
			Usage:     "present a finger's minutiae: 3 bytes each, ISO/IEC 19794-2's compact card format, from FILE or - for standard input",
			ArgsUsage: "FILE",
			Description: "Over a contactless interface the card takes them under secure messaging alone: add --secure. " +
				"A verified finger stands in for the PIN where the card says \"PIN or OCC\".",
			Flags:     []cli.Flag{finger},
			Arguments: []cli.Argument{&cli.StringArg{Name: "file"}},
			Action:    occVerify,
		}},
	}
}

type occJSON struct {
	Reference string `json:"reference"`
	Name      string `json:"name"`
	Finger    byte   `json:"finger"`
	Least     int    `json:"least_minutiae,omitempty"`
	Most      int    `json:"most_minutiae,omitempty"`
	Verified  bool   `json:"verified"`
	Blocked   bool   `json:"blocked"`
	Retries   *int   `json:"retries,omitempty"`
}

func occStatus(ctx context.Context, cmd *cli.Command) error {
	return onCard(ctx, cmd, func(c *piv.Card) error {
		group, err := c.Get[piv.BiometricGroup](ctx)
		if errors.Is(err, iso7816.ErrFileNotFound) {
			return explained{msg: "the card does no on-card comparison: it has no BIT Group Template", err: err}
		}
		if err != nil && !errors.Is(err, piv.ErrNonconformant) {
			return err
		}
		var fingers []occJSON
		for _, value := range group.BITs {
			bit, err := biometric.ParseBIT(value)
			if err != nil {
				return fmt.Errorf("a BIT: %w", err)
			}
			ref := piv.Reference(bit.Reference)
			f := occJSON{
				Reference: fmt.Sprintf("%02X", bit.Reference),
				Name:      strings.TrimSuffix(ref.String(), fmt.Sprintf(" (%02X)", bit.Reference)),
				Finger:    bit.Header.Subtype,
			}
			if p := bit.Header.Parameters; p != nil {
				f.Least, f.Most = int(p.Minutiae[0]), int(p.Minutiae[1])
			}
			st, err := c.VerificationStatus(ctx, ref)
			if err != nil {
				return err
			}
			f.Verified, f.Blocked = st.Verified, st.Blocked
			if !st.Verified {
				f.Retries = &st.Retries
			}
			fingers = append(fingers, f)
		}
		return report(cmd, fingers, func(w io.Writer) error {
			tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
			for _, f := range fingers {
				status := "verified"
				switch {
				case f.Blocked:
					status = "blocked"
				case !f.Verified:
					status = fmt.Sprintf("%d tries left", *f.Retries)
				}
				_, _ = fmt.Fprintf(tw, "%s (%s)\t%s\t%s, %d to %d minutiae\n", f.Name, f.Reference, status, fingerName(f.Finger), f.Least, f.Most)
			}
			return tw.Flush()
		})
	})
}

// fingerName is a finger position, SP 800-76-2 table 8 column B.
func fingerName(subtype byte) string {
	side := map[byte]string{0x01: "right", 0x02: "left"}[subtype&0x03]
	finger := map[byte]string{0x04: "thumb", 0x08: "index finger", 0x0C: "middle finger", 0x10: "ring finger", 0x14: "little finger"}[subtype&0x1C]
	if side == "" || finger == "" {
		return fmt.Sprintf("finger %02X", subtype)
	}
	return side + " " + finger
}

func occVerify(ctx context.Context, cmd *cli.Command) error {
	ref, ok := map[string]piv.Reference{"primary": piv.PrimaryFingerOCC, "secondary": piv.SecondaryFingerOCC}[cmd.String("finger")]
	if !ok {
		return usage("--finger %q: primary or secondary", cmd.String("finger"))
	}
	path := cmd.StringArg("file")
	if path == "" {
		return usage("the minutiae: a FILE, or - for standard input")
	}
	var minutiae []byte
	var err error
	if path == "-" {
		minutiae, err = io.ReadAll(cmd.Root().Reader)
	} else {
		minutiae, err = os.ReadFile(path)
	}
	if err != nil {
		return err
	}
	return onCard(ctx, cmd, func(c *piv.Card) error {
		if err := c.VerifyFinger(ctx, ref, minutiae); err != nil {
			if n, failed := retriesOf(err); failed {
				return explained{msg: fmt.Sprintf("the finger does not match: %d tries left", n), err: err}
			}
			return err
		}
		_, err := fmt.Fprintf(cmd.Root().Writer, "%v: verified\n", ref)
		return err
	})
}

func retriesOf(err error) (int, bool) {
	if s, ok := errors.AsType[iso7816.Status](err); ok {
		return s.RetriesLeft()
	}
	return 0, false
}

// issueCVCCommand makes the card's secure messaging CVC.
func issueCVCCommand() *cli.Command {
	return &cli.Command{
		Name:  "cvc",
		Usage: "write the CVC that vouches for the card's secure messaging key, signed by the content signer, SP 800-73-5 part 2 §4.1.5",
		Description: "The key is --public-key's, or, with --generate, one the card makes in 04 for that cipher suite, which " +
			"needs the management key (PIV_MANAGEMENT_KEY). The CVC names the card by the CHUID's Card UUID. It is " +
			"written to --out or standard output: how it goes onto the card SP 800-73-5 leaves to the card's maker. " +
			"The signer is ECDSA, P-256 for cipher suite 2 and P-384 for 7; or, with --intermediate, an intermediate " +
			"CVC's key, given as --intermediate-key, which the content signer's RSA key signed.",
		Flags: append([]cli.Flag{
			&cli.StringFlag{Name: "public-key", Usage: "the card's secure messaging key, a PEM public key in `FILE`"},
			&cli.StringFlag{Name: "generate", Usage: "generate the key on the card for cipher suite `SUITE`: cs2 or cs7"},
			&cli.StringFlag{Name: "intermediate", Usage: "the intermediate CVC that signs it, in `FILE`, as the Secure Messaging Certificate Signer holds it"},
			&cli.StringFlag{Name: "intermediate-key", Usage: "the intermediate CVC's private key, PEM in `FILE`"},
			&cli.StringFlag{Name: "out", Usage: "write the CVC to `FILE`"},
		}, append(slicesWithout(signerFlags, "digest"), administrationFlags...)...),
		Action: issueCVC,
	}
}

func slicesWithout(flags []cli.Flag, name string) []cli.Flag {
	var out []cli.Flag
	for _, f := range flags {
		if f.Names()[0] != name {
			out = append(out, f)
		}
	}
	return out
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
		if pub, err = readECDHKey(cmd.String("public-key")); err != nil {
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
	if err := administer(ctx, cmd, c, key); err != nil {
		return nil, err
	}
	return c.GenerateSecureMessagingKey(ctx, alg)
}

// readECDHKey reads a PEM public key on P-256 or P-384.
func readECDHKey(path string) (*ecdh.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, usage("%s holds no PEM", path)
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	type ecdhKey interface {
		ECDH() (*ecdh.PublicKey, error)
	}
	k, ok := key.(ecdhKey)
	if !ok {
		return nil, usage("%s holds a %T, not an EC key", path, key)
	}
	return k.ECDH()
}
