package cli

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/smartcard-go/clikit/cobrax"
	"github.com/spf13/cobra"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/cmd/piv/internal/clierr"
	"github.com/smartcard-go/piv/cmd/piv/internal/pki"
	"github.com/smartcard-go/piv/cmd/piv/internal/render"
	"github.com/smartcard-go/piv/cmd/piv/internal/session"
)

func (a *App) certificatesCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "certificates",
		Aliases: []string{"certs", "cert"},
		Short:   "the certificate in each slot",
		Long: slotHelp + " Importing, deleting and self-signing write to the card, which needs the " +
			"administration key, read in hex from PIV_ADMIN_KEY or asked for.",
	}
	cmd.AddCommand(
		a.certShowCmd(),
		a.certExportCmd(),
		a.certImportCmd(),
		a.certDeleteCmd(),
		a.certRequestCmd(),
		a.certSelfSignCmd(),
	)
	return cmd
}

func (a *App) certShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:               "show SLOT",
		Short:             "show the certificate in SLOT: subject, issuer, validity, key, usages, policies, names",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobrax.CompleteArgs(completeAllSlots),
		RunE: func(cmd *cobra.Command, args []string) error {
			slot, err := parseSlotArg(cmd, args)
			if err != nil {
				return err
			}
			return a.showCertificateObject(cmd.Context(), slot)
		},
	}
}

func (a *App) certExportCmd() *cobra.Command {
	var asDER bool
	var outPath string
	cmd := &cobra.Command{
		Use:               "export SLOT",
		Short:             "write the certificate in SLOT, as PEM or DER",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobrax.CompleteArgs(completeAllSlots),
		RunE: func(cmd *cobra.Command, args []string) error {
			slot, err := parseSlotArg(cmd, args)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			var der []byte
			var jsonCert *render.CertificateJSON
			err = a.Session.OnCard(ctx, func(c *piv.Card) error {
				cert, err := c.Certificate(ctx, slot)
				if errors.Is(err, piv.ErrNotFound) {
					return clierr.Explain(fmt.Sprintf("slot %v holds no certificate", slot), err)
				}
				if err != nil {
					return err
				}
				if a.JSON {
					j := render.CertificateOf(c, slot, cert, true)
					jsonCert = &j
					return nil
				}
				der = cert.Raw
				return nil
			})
			if err != nil {
				return err
			}
			if jsonCert != nil {
				return a.Report(jsonCert, nil)
			}
			return a.OutputEncoded(outPath, asDER, "CERTIFICATE", der)
		},
	}
	cmd.Flags().BoolVar(&asDER, "der", false, "write DER, binary, rather than PEM")
	cmd.Flags().StringVar(&outPath, "out", "", "write to FILE rather than to standard output")
	return cmd
}

func (a *App) certImportCmd() *cobra.Command {
	var compress, force bool
	var af *adminAlgFlags
	cmd := &cobra.Command{
		Use:               "import SLOT FILE",
		Short:             "put the PEM or DER certificate in FILE in SLOT",
		Args:              cobra.RangeArgs(1, 2),
		ValidArgsFunction: cobrax.CompleteArgs(completeAllSlots, cobrax.CompleteFiles),
		RunE: func(cmd *cobra.Command, args []string) error {
			slot, err := parseSlotArg(cmd, args)
			if err != nil {
				return err
			}
			path := argAt(args, 1)
			if path == "" {
				return clierr.Usage("give a FILE holding a PEM or DER certificate; see %s --help", cmd.CommandPath())
			}
			cert, err := pki.ReadCertificate(path)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			err = a.Session.Administered(ctx, af.algorithm(), func(c *piv.Card) error {
				if err := a.Session.ConfirmReplace(ctx, c, slot, force, "replace it"); err != nil {
					return err
				}
				return putCert(ctx, c, slot, cert, compress)
			})
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(a.Out, "%v: %s\n", slot, cert.Subject)
			return err
		},
	}
	cmd.Flags().BoolVar(&compress, "compress", false, "compress the certificate with gzip, for one too large for the card")
	cmd.Flags().BoolVar(&force, "force", false, "replace what is there without asking")
	af = bindAdminAlgFlags(cmd)
	return cmd
}

func (a *App) certDeleteCmd() *cobra.Command {
	var force bool
	var af *adminAlgFlags
	cmd := &cobra.Command{
		Use:               "delete SLOT",
		Short:             "delete the certificate in SLOT",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobrax.CompleteArgs(completeAllSlots),
		RunE: func(cmd *cobra.Command, args []string) error {
			slot, err := parseSlotArg(cmd, args)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			return a.Session.Administered(ctx, af.algorithm(), func(c *piv.Card) error {
				cert, err := c.Certificate(ctx, slot)
				if err != nil {
					return err
				}
				if err := a.Session.Confirm(force, fmt.Sprintf("delete the certificate for %s in slot %v?", cert.Subject, slot)); err != nil {
					return err
				}
				return c.DeleteCertificate(ctx, slot)
			})
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "replace what is there without asking")
	af = bindAdminAlgFlags(cmd)
	return cmd
}

func (a *App) certRequestCmd() *cobra.Command {
	var subjectStr, pubPath, outPath string
	cmd := &cobra.Command{
		Use:               "request SLOT",
		Short:             "write a certificate signing request for the key in SLOT, signed by it",
		Long:              "The key's public key is its certificate's, or --public's, such as piv keys generate wrote.",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobrax.CompleteArgs(completeSigningSlots),
		RunE: func(cmd *cobra.Command, args []string) error {
			slot, err := parseSlotArg(cmd, args)
			if err != nil {
				return err
			}
			subject, err := pki.ParseName(subjectStr)
			if err != nil {
				return err
			}
			var public crypto.PublicKey
			if pubPath != "" {
				if public, err = pki.ReadPublicKey(pubPath); err != nil {
					return err
				}
			}
			ctx := cmd.Context()
			prompt := session.PINPrompt{Session: a.Session}
			var der []byte
			err = a.Session.OnCard(ctx, func(c *piv.Card) error {
				key, err := keyOf(ctx, c, slot, public)
				if err != nil {
					return err
				}
				c.SetPINPrompt(prompt.Ask)
				der, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: subject}, key.Signer(ctx))
				return err
			})
			if err != nil {
				return prompt.Explain(err)
			}
			return a.Output(outPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
		},
	}
	cmd.Flags().StringVar(&subjectStr, "subject", "", "the subject, as RFC 4514 writes a name: NAME such as CN=A. Person,O=Agency,C=US")
	_ = cmd.MarkFlagRequired("subject")
	markNoFileFlags(cmd, "subject")
	cmd.Flags().StringVar(&pubPath, "public", "", "the key's public key or certificate, as PEM in FILE, for a slot without a certificate")
	markPublicFlag(cmd, "public")
	cmd.Flags().StringVar(&outPath, "out", "", "write to FILE rather than to standard output")
	return cmd
}

func (a *App) certSelfSignCmd() *cobra.Command {
	var subjectStr, pubPath string
	var days int
	var compress, force bool
	var af *adminAlgFlags
	cmd := &cobra.Command{
		Use:               "selfsign SLOT",
		Short:             "make a certificate for the key in SLOT, signed by it, and put it in SLOT",
		Long:              "The key's public key is --public's, or its present certificate's.",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobrax.CompleteArgs(completeSigningSlots),
		RunE: func(cmd *cobra.Command, args []string) error {
			slot, err := parseSlotArg(cmd, args)
			if err != nil {
				return err
			}
			subject, err := pki.ParseName(subjectStr)
			if err != nil {
				return err
			}
			if days < 1 {
				return clierr.Usage("--days %d: at least 1", days)
			}
			var public crypto.PublicKey
			if pubPath != "" {
				if public, err = pki.ReadPublicKey(pubPath); err != nil {
					return err
				}
			}
			ctx := cmd.Context()
			prompt := session.PINPrompt{Session: a.Session}
			var cert *x509.Certificate
			err = a.Session.Administered(ctx, af.algorithm(), func(c *piv.Card) error {
				if err := a.Session.ConfirmReplace(ctx, c, slot, force, "replace the certificate"); err != nil {
					return err
				}
				key, err := keyOf(ctx, c, slot, public)
				if err != nil {
					return err
				}
				c.SetPINPrompt(prompt.Ask)
				cert, err = pki.SelfSigned(ctx, key, &subject, days)
				if err != nil {
					return prompt.Explain(err)
				}
				return putCert(ctx, c, slot, cert, compress)
			})
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(a.Out, "%v: %s, until %s\n", slot, cert.Subject, cert.NotAfter.Format(time.DateOnly))
			return err
		},
	}
	cmd.Flags().StringVar(&subjectStr, "subject", "", "the subject, as RFC 4514 writes a name: NAME such as CN=A. Person,O=Agency,C=US")
	_ = cmd.MarkFlagRequired("subject")
	cmd.Flags().StringVar(&pubPath, "public", "", "the key's public key or certificate, as PEM in FILE, for a slot without a certificate")
	markPublicFlag(cmd, "public")
	cmd.Flags().IntVar(&days, "days", 365, "how many DAYS it is valid for")
	markNoFileFlags(cmd, "subject", "days")
	cmd.Flags().BoolVar(&compress, "compress", false, "compress the certificate with gzip, for one too large for the card")
	cmd.Flags().BoolVar(&force, "force", false, "replace what is there without asking")
	af = bindAdminAlgFlags(cmd)
	return cmd
}

func putCert(ctx context.Context, c *piv.Card, slot piv.Slot, cert *x509.Certificate, compress bool) error {
	if compress {
		return c.PutCompressedCertificate(ctx, slot, cert)
	}
	return c.PutCertificate(ctx, slot, cert)
}
