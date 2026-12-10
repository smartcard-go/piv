package cli

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/smartcard-go/clikit/cobrax"
	"github.com/spf13/cobra"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/cmd/piv/internal/clierr"
	"github.com/smartcard-go/piv/cmd/piv/internal/pki"
	"github.com/smartcard-go/piv/cmd/piv/internal/render"
	"github.com/smartcard-go/piv/cmd/piv/internal/session"
)

func (a *App) keysCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "keys",
		Aliases: []string{"key"},
		Short:   "generate the private key in a slot, and use it",
		Long: slotHelp + " A PIN the key needs is asked for without echo, or read from PIV_PIN. " +
			"Generating a key needs the administration key, read in hex from PIV_ADMIN_KEY or asked for.",
	}
	cmd.AddCommand(
		a.keysGenerateCmd(),
		a.keysExportCmd(),
		a.keysSignCmd(),
		a.keysVerifyCmd(),
		a.keysEncryptCmd(),
		a.keysDecryptCmd(),
		a.keysECDHCommand(),
	)
	return cmd
}

type generateRequest struct {
	slot       piv.Slot
	alg        piv.Algorithm
	adminAlg   piv.Algorithm
	selfsign   bool
	subjectStr string
	days       int
	compress   bool
	force      bool
	outPath    string
}

func (a *App) keysGenerateCmd() *cobra.Command {
	algFlag := newKeyAlgFlag()
	var req generateRequest
	var af *adminAlgFlags

	cmd := &cobra.Command{
		Use:   "generate SLOT",
		Short: "generate a new key pair in SLOT, and write its public key as PEM",
		Long: "The key replaces the slot's; its certificate is left as it was, unless --selfsign, with --subject, " +
			"puts one for the new key there.",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobrax.CompleteArgs(completeGenerationSlots),
		RunE: func(cmd *cobra.Command, args []string) error {
			slot, err := parseSlotArg(cmd, args)
			if err != nil {
				return err
			}
			req.slot = slot
			req.alg = algFlag.val
			req.adminAlg = af.algorithm()
			return a.runKeysGenerate(cmd.Context(), req)
		},
	}
	cmd.Flags().Var(algFlag, "algorithm", "the key's ALGORITHM: "+sortedNames(keyAlgMap))
	_ = cmd.RegisterFlagCompletionFunc("algorithm", completeKeyAlgs)
	cmd.Flags().BoolVar(&req.selfsign, "selfsign", false, "put a certificate for the new key in the slot, signed by it, for --subject")
	cmd.Flags().StringVar(&req.subjectStr, "subject", "", "the subject, as RFC 4514 writes a name: NAME such as CN=A. Person,O=Agency,C=US")
	cmd.Flags().IntVar(&req.days, "days", 365, "how many DAYS the --selfsign certificate is valid for")
	cmd.Flags().BoolVar(&req.compress, "compress", false, "compress the certificate with gzip, for one too large for the card")
	cmd.Flags().StringVar(&req.outPath, "out", "", "write to FILE rather than to standard output")
	cmd.Flags().BoolVar(&req.force, "force", false, "replace what is there without asking")
	markNoFileFlags(cmd, "subject", "days")
	af = bindAdminAlgFlags(cmd)
	return cmd
}

func (a *App) runKeysGenerate(ctx context.Context, req generateRequest) error {
	if !req.slot.Generation() {
		return clierr.Usage("the card generates keys only in 9a, 9c, 9d, or 9e, not %v", req.slot)
	}
	switch {
	case !req.selfsign && req.compress:
		return clierr.Usage("--compress compresses the --selfsign certificate: give --selfsign too")
	case !req.selfsign && req.subjectStr != "":
		return clierr.Usage("--subject is the --selfsign certificate's: give --selfsign too")
	case req.selfsign && req.subjectStr == "":
		return clierr.Usage("--selfsign needs --subject, such as --subject \"CN=A. Person\"")
	}
	var subject *pkix.Name
	if req.selfsign {
		if req.days < 1 {
			return clierr.Usage("--days %d: at least 1", req.days)
		}
		n, err := pki.ParseName(req.subjectStr)
		if err != nil {
			return err
		}
		if req.slot == piv.SlotKeyManagement {
			return clierr.Usage("--selfsign: the key management key does not sign, SP 800-73-5 part 2 §3.2.4; request its certificate from a CA")
		}
		subject = &n
	}
	var der []byte
	var cert *x509.Certificate
	prompt := session.PINPrompt{Session: a.Session}
	err := a.Session.Administered(ctx, req.adminAlg, func(c *piv.Card) error {
		if err := a.Session.ConfirmReplace(ctx, c, req.slot, req.force, "replace its key, which cannot be undone"); err != nil {
			return err
		}
		key, err := c.GenerateKey(ctx, req.slot, req.alg)
		if err != nil {
			return err
		}
		if der, err = x509.MarshalPKIXPublicKey(key.Public()); err != nil {
			return err
		}
		if subject == nil {
			return nil
		}
		c.SetPINPrompt(prompt.Ask)
		if cert, err = pki.SelfSigned(ctx, key, subject, req.days); err != nil {
			return prompt.Explain(err)
		}
		return putCert(ctx, c, req.slot, cert, req.compress)
	})
	if err != nil {
		return err
	}
	if cert != nil {
		_, _ = fmt.Fprintf(a.Err, "%v: %s, until %s\n", req.slot, cert.Subject, cert.NotAfter.Format(time.DateOnly))
	}
	return a.Output(req.outPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func (a *App) keysExportCmd() *cobra.Command {
	var asDER bool
	var outPath string
	cmd := &cobra.Command{
		Use:               "export SLOT",
		Short:             "write the public key in SLOT, as PEM or DER, from the slot's certificate",
		Long:              "SP 800-73 has no command that reads a key's public key; the slot's certificate holds it.",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobrax.CompleteArgs(completeAllSlots),
		RunE: func(cmd *cobra.Command, args []string) error {
			slot, err := parseSlotArg(cmd, args)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			var der []byte
			err = a.Session.OnCard(ctx, func(c *piv.Card) error {
				key, err := c.Key(ctx, slot)
				if errors.Is(err, piv.ErrNotFound) {
					return clierr.Explain(fmt.Sprintf("slot %v holds no certificate, which is where its key's public key is kept", slot), err)
				}
				if err != nil {
					return err
				}
				der, err = x509.MarshalPKIXPublicKey(key.Public())
				return err
			})
			if err != nil {
				return err
			}
			return a.OutputEncoded(outPath, asDER, "PUBLIC KEY", der)
		},
	}
	cmd.Flags().BoolVar(&asDER, "der", false, "write DER, binary, rather than PEM")
	cmd.Flags().StringVar(&outPath, "out", "", "write to FILE rather than to standard output")
	return cmd
}

func (a *App) keysSignCmd() *cobra.Command {
	var pss bool
	var pubPath, outPath string
	var hf *hashFlag
	cmd := &cobra.Command{
		Use:   "sign SLOT [FILE]",
		Short: "sign FILE, or standard input, with the key in SLOT",
		Long: "The data is hashed with --hash, then signed: ECDSA as ASN.1 " +
			"DER, RSA as PKCS #1 v1.5 or, with --pss, PSS with a salt the hash's size.",
		Args:              cobra.RangeArgs(1, 2),
		ValidArgsFunction: cobrax.CompleteArgs(completeSigningSlots, cobrax.CompleteFiles),
		RunE: func(cmd *cobra.Command, args []string) error {
			slot, err := parseSlotArg(cmd, args)
			if err != nil {
				return err
			}
			if !slot.Signing() {
				return clierr.Usage("the card signs only with 9a, 9c, or 9e, not %v", slot)
			}
			data, err := a.Input(cmd, argAt(args, 1))
			if err != nil {
				return err
			}
			hh := hf.val.New()
			hh.Write(data)
			digest := hh.Sum(nil)

			var opts crypto.SignerOpts = hf.val
			if pss {
				opts = &rsa.PSSOptions{Hash: hf.val, SaltLength: rsa.PSSSaltLengthEqualsHash}
			}
			ctx := cmd.Context()
			return a.useKey(ctx, slot, pubPath, outPath, true, func(k *piv.Key) ([]byte, error) {
				return k.Sign(ctx, digest, opts)
			})
		},
	}
	hf = bindHashFlag(cmd)
	cmd.Flags().BoolVar(&pss, "pss", false, "sign with RSA PSS")
	cmd.Flags().StringVar(&pubPath, "public", "", "the key's public key or certificate, as PEM in FILE, for a slot without a certificate")
	markPublicFlag(cmd, "public")
	cmd.Flags().StringVar(&outPath, "out", "", "write to FILE rather than to standard output")
	return cmd
}

func (a *App) keysVerifyCmd() *cobra.Command {
	var pss bool
	var pubPath string
	var hf *hashFlag
	cmd := &cobra.Command{
		Use:               "verify SLOT FILE SIGNATURE",
		Short:             "check that SIGNATURE, of FILE, was made by the key in SLOT",
		Long:              "The public key is the slot's certificate's, or --public's. --hash and --pss are as keys sign took them. No PIN is needed.",
		Args:              cobra.RangeArgs(1, 3),
		ValidArgsFunction: cobrax.CompleteArgs(completeSigningSlots, cobrax.CompleteFiles, cobrax.CompleteFiles),
		RunE: func(cmd *cobra.Command, args []string) error {
			slot, err := parseSlotArg(cmd, args)
			if err != nil {
				return err
			}
			filePath, sigPath := argAt(args, 1), argAt(args, 2)
			if filePath == "" || sigPath == "" {
				return clierr.Usage("give SLOT, FILE and SIGNATURE; see %s --help", cmd.CommandPath())
			}
			data, err := os.ReadFile(filePath)
			if err != nil {
				return err
			}
			sig, err := os.ReadFile(sigPath)
			if err != nil {
				return err
			}
			public, err := a.slotPublicKey(cmd.Context(), slot, pubPath)
			if err != nil {
				return err
			}
			hh := hf.val.New()
			hh.Write(data)
			if err := pki.VerifySignature(public, hf.val, hh.Sum(nil), sig, pss); err != nil {
				return clierr.Explain("the signature does not hold: "+err.Error(), piv.ErrSignature)
			}
			_, err = fmt.Fprintln(a.Out, "the signature holds")
			return err
		},
	}
	hf = bindHashFlag(cmd)
	cmd.Flags().BoolVar(&pss, "pss", false, "a signature of RSA PSS")
	cmd.Flags().StringVar(&pubPath, "public", "", "the key's public key or certificate, as PEM in FILE, for a slot without a certificate")
	markPublicFlag(cmd, "public")
	return cmd
}

func (a *App) keysEncryptCmd() *cobra.Command {
	var oaep bool
	var pubPath, outPath string
	var hf *hashFlag
	cmd := &cobra.Command{
		Use:   "encrypt SLOT [FILE]",
		Short: "encrypt FILE, or standard input, to the RSA key in SLOT",
		Long: "The public key is the slot's certificate's, or --public's; the card is not asked to do " +
			"anything, as encrypting needs no private key. The plaintext is padded as PKCS #1 v1.5 or, with " +
			"--oaep, OAEP with --hash for both the label and MGF1. SLOT is 9d, or 82 to 95.",
		Args:              cobra.RangeArgs(1, 2),
		ValidArgsFunction: cobrax.CompleteArgs(completeEstablishingSlots, cobrax.CompleteFiles),
		RunE: func(cmd *cobra.Command, args []string) error {
			slot, err := parseSlotArg(cmd, args)
			if err != nil {
				return err
			}
			if !slot.KeyEstablishment() {
				return clierr.Usage("the card decrypts only with 9d, or 82 to 95, not %v", slot)
			}
			plaintext, err := a.Input(cmd, argAt(args, 1))
			if err != nil {
				return err
			}
			public, err := a.slotPublicKey(cmd.Context(), slot, pubPath)
			if err != nil {
				return err
			}
			pub, ok := public.(*rsa.PublicKey)
			if !ok {
				return clierr.Usage("the key in %v is %s, not RSA: an ECC key agrees a secret, with keys ecdh", slot, render.PublicKeyName(public))
			}
			var ciphertext []byte
			if oaep {
				ciphertext, err = rsa.EncryptOAEP(hf.val.New(), rand.Reader, pub, plaintext, nil)
			} else {
				//nolint:staticcheck // SP 800-73-5 part 2 Appendix A.5.1: matches what the card decrypts
				ciphertext, err = rsa.EncryptPKCS1v15(rand.Reader, pub, plaintext)
			}
			if err != nil {
				return err
			}
			return a.OutputBinary(outPath, ciphertext)
		},
	}
	cmd.Flags().BoolVar(&oaep, "oaep", false, "encrypt with RSA OAEP")
	hf = bindHashFlag(cmd)
	cmd.Flags().StringVar(&pubPath, "public", "", "the key's public key or certificate, as PEM in FILE, for a slot without a certificate")
	markPublicFlag(cmd, "public")
	cmd.Flags().StringVar(&outPath, "out", "", "write to FILE rather than to standard output")
	return cmd
}

func (a *App) keysDecryptCmd() *cobra.Command {
	var oaep bool
	var pubPath, outPath string
	var hf *hashFlag
	cmd := &cobra.Command{
		Use:   "decrypt SLOT [FILE]",
		Short: "decrypt FILE, or standard input, with the RSA key in SLOT",
		Long: "The ciphertext is PKCS #1 v1.5 or, with --oaep, OAEP with " +
			"--hash for both the label and MGF1.",
		Args:              cobra.RangeArgs(1, 2),
		ValidArgsFunction: cobrax.CompleteArgs(completeEstablishingSlots, cobrax.CompleteFiles),
		RunE: func(cmd *cobra.Command, args []string) error {
			slot, err := parseSlotArg(cmd, args)
			if err != nil {
				return err
			}
			if !slot.KeyEstablishment() {
				return clierr.Usage("the card decrypts only with 9d, or 82 to 95, not %v", slot)
			}
			ciphertext, err := a.Input(cmd, argAt(args, 1))
			if err != nil {
				return err
			}
			var opts crypto.DecrypterOpts
			if oaep {
				opts = &rsa.OAEPOptions{Hash: hf.val}
			}
			ctx := cmd.Context()
			return a.useKey(ctx, slot, pubPath, outPath, true, func(k *piv.Key) ([]byte, error) {
				return k.Decrypt(ctx, ciphertext, opts)
			})
		},
	}
	cmd.Flags().BoolVar(&oaep, "oaep", false, "decrypt RSA OAEP")
	hf = bindHashFlag(cmd)
	cmd.Flags().StringVar(&pubPath, "public", "", "the key's public key or certificate, as PEM in FILE, for a slot without a certificate")
	markPublicFlag(cmd, "public")
	cmd.Flags().StringVar(&outPath, "out", "", "write to FILE rather than to standard output")
	return cmd
}

func (a *App) keysECDHCommand() *cobra.Command {
	var pubPath, outPath string
	cmd := &cobra.Command{
		Use:   "ecdh SLOT PEER",
		Short: "the shared secret of the ECC key in SLOT and PEER's public key",
		Long: "PEER is a PEM public key or certificate. The shared secret, " +
			"the X coordinate of SP 800-56A's ECC CDH, is written in hex.",
		Args:              cobra.RangeArgs(1, 2),
		ValidArgsFunction: cobrax.CompleteArgs(completeEstablishingSlots, cobrax.CompleteFiles),
		RunE: func(cmd *cobra.Command, args []string) error {
			slot, err := parseSlotArg(cmd, args)
			if err != nil {
				return err
			}
			if !slot.KeyEstablishment() {
				return clierr.Usage("the card agrees a secret only with 9d, or 82 to 95, not %v", slot)
			}
			peerPath := argAt(args, 1)
			if peerPath == "" {
				return clierr.Usage("give PEER, the other party's public key or certificate as PEM; see %s --help", cmd.CommandPath())
			}
			peer, err := pki.ReadECDHPublicKey(peerPath)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			return a.useKey(ctx, slot, pubPath, outPath, false, func(k *piv.Key) ([]byte, error) {
				z, err := k.ECDH(ctx, peer)
				if err != nil {
					return nil, err
				}
				defer clear(z)
				return []byte(hex.EncodeToString(z) + "\n"), nil
			})
		},
	}
	cmd.Flags().StringVar(&pubPath, "public", "", "the key's public key or certificate, as PEM in FILE, for a slot without a certificate")
	markPublicFlag(cmd, "public")
	cmd.Flags().StringVar(&outPath, "out", "", "write to FILE rather than to standard output")
	return cmd
}

func (a *App) useKey(ctx context.Context, slot piv.Slot, pubPath, outPath string, binaryOut bool, fn func(*piv.Key) ([]byte, error)) error {
	var public crypto.PublicKey
	if pubPath != "" {
		var err error
		if public, err = pki.ReadPublicKey(pubPath); err != nil {
			return err
		}
	}
	r, err := a.Session.PickReader(ctx)
	if err != nil {
		return err
	}
	prompt := session.PINPrompt{Session: a.Session}
	out, err := session.WithCard(ctx, a.Session, r, func(c *piv.Card) ([]byte, error) {
		key, err := keyOf(ctx, c, slot, public)
		if err != nil {
			return nil, err
		}
		c.SetPINPrompt(prompt.Ask)
		return fn(key)
	})
	defer clear(out)
	if err != nil {
		return prompt.Explain(err)
	}
	if binaryOut {
		return a.OutputBinary(outPath, out)
	}
	return a.Output(outPath, out)
}

func (a *App) slotPublicKey(ctx context.Context, slot piv.Slot, pubPath string) (crypto.PublicKey, error) {
	if pubPath != "" {
		return pki.ReadPublicKey(pubPath)
	}
	var public crypto.PublicKey
	err := a.Session.OnCard(ctx, func(c *piv.Card) error {
		key, err := keyOf(ctx, c, slot, nil)
		if err == nil {
			public = key.Public()
		}
		return err
	})
	return public, err
}

func keyOf(ctx context.Context, c *piv.Card, slot piv.Slot, public crypto.PublicKey) (*piv.Key, error) {
	if public != nil {
		return c.KeyFor(slot, public)
	}
	key, err := c.Key(ctx, slot)
	if errors.Is(err, piv.ErrNotFound) {
		return nil, clierr.Explain(fmt.Sprintf("slot %v holds no certificate to take the key's public key from: give it with --public", slot), err)
	}
	if err != nil {
		return nil, fmt.Errorf("the public key of %v, from its certificate: %w; give it with --public", slot, err)
	}
	return key, nil
}
