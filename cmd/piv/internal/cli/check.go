package cli

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/smartcard-go/clikit/sheet"
	"github.com/spf13/cobra"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/cmd/piv/internal/clierr"
	"github.com/smartcard-go/piv/cmd/piv/internal/pki"
	"github.com/smartcard-go/piv/cmd/piv/internal/render"
	"github.com/smartcard-go/piv/cmd/piv/internal/session"
)

type revocationFlags struct {
	crlFiles  []string
	fetchCRLs bool
	ocsp      bool
}

func bindRevocationFlags(cmd *cobra.Command) *revocationFlags {
	f := &revocationFlags{}
	cmd.Flags().StringSliceVar(&f.crlFiles, "crl", nil, "check that no certificate in the path is revoked, against the CRL in FILE, DER or PEM: one for each CA")
	cmd.Flags().BoolVar(&f.fetchCRLs, "fetch-crls", false, "check that no certificate in the path is revoked, against the CRLs its distribution points name, fetched over HTTP")
	cmd.Flags().BoolVar(&f.ocsp, "ocsp", false, "check that no certificate in the path is revoked, against its OCSP responder over HTTP")
	return f
}

func (f *revocationFlags) options(a *App) pki.RevocationOptions {
	return pki.RevocationOptions{
		CRLFiles:  f.crlFiles,
		FetchCRLs: f.fetchCRLs,
		OCSP:      f.ocsp,
		FetchCRL:  a.FetchCRL,
		FetchOCSP: a.FetchOCSP,
	}
}

func (a *App) checkCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "check",
		Short: "check that the card is genuine",
		Long: "Each check validates the certificates it meets against --roots, with --intermediates. " +
			"--crl, --fetch-crls, or --ocsp checks the path for revoked certificates too.",
	}
	cmd.AddCommand(
		a.checkCardCmd(),
		a.checkSignaturesCmd(),
	)
	return cmd
}

func (a *App) checkCardCmd() *cobra.Command {
	var rootsPath, intermediatesPath string
	var cak, sm, sym bool
	symAlg := newSymAlgFlag("--sym-algorithm")
	var rf *revocationFlags

	cmd := &cobra.Command{
		Use:   "card",
		Short: "authenticate the card: have it prove it holds a key its issuer certified",
		Long: "By default PKI-AUTH, FIPS 201-3 §6.2.3.1: the card signs a random challenge with the " +
			"PIV authentication key, 9A, which needs the PIN. --cak is PKI-CAK, with the card authentication " +
			"key, 9E, and --sm is SM-AUTH, with the secure messaging key, whose CVC is checked against the " +
			"Secure Messaging Certificate Signer; neither needs the PIN. Each validates a certificate against " +
			"--roots. --sym is SYM-CAK, which FIPS 201-3 deprecates: the card encrypts a challenge with its " +
			"symmetric card authentication key, which you hold too, read in hex from PIV_CARD_AUTH_KEY or " +
			"asked for; no certificate is involved.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if sym {
				if cak || sm {
					return clierr.Usage("--sym is a mechanism of its own, not with --cak or --sm")
				}
				return a.authenticateSymmetric(cmd, symAlg.val)
			}
			if rootsPath == "" {
				return clierr.Usage("--roots is needed, to validate the card's certificate; see %s --help", cmd.CommandPath())
			}
			verify, err := pki.VerifyOptions(rootsPath, intermediatesPath)
			if err != nil {
				return err
			}
			verify.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
			if sm {
				if cak {
					return clierr.Usage("--sm and --cak are different mechanisms")
				}
				verify.KeyUsages = nil
				return a.authenticateSM(cmd, verify, rf.options(a))
			}
			return a.authenticatePKI(cmd, cak, verify, rf.options(a))
		},
	}

	cmd.Flags().StringVar(&rootsPath, "roots", "", "the trust anchors, as PEM certificates in FILE")
	cmd.Flags().StringVar(&intermediatesPath, "intermediates", "", "intermediate CA certificates, as PEM in FILE")
	cmd.Flags().BoolVar(&cak, "cak", false, "PKI-CAK: the card authentication key, 9E, which needs no PIN")
	cmd.Flags().BoolVar(&sm, "sm", false, "SM-AUTH: the secure messaging key, which needs no PIN; shows the card's CVC")
	cmd.Flags().BoolVar(&sym, "sym", false, "SYM-CAK, deprecated: the symmetric card authentication key, 9E, which you hold")
	cmd.Flags().Var(symAlg, "sym-algorithm", "the symmetric key's ALGORITHM, with --sym: "+sortedNames(symAlgMap)+"; by default, the one its length says")
	rf = bindRevocationFlags(cmd)
	return cmd
}

func (a *App) authenticatePKI(cmd *cobra.Command, cak bool, verify x509.VerifyOptions, rev pki.RevocationOptions) error {
	ctx := cmd.Context()
	slot, mechanism := piv.SlotAuthentication, "PKI-AUTH"
	if cak {
		slot, mechanism = piv.SlotCardAuthentication, "PKI-CAK"
	}
	r, err := a.Session.PickReader(ctx)
	if err != nil {
		return err
	}
	prompt := session.PINPrompt{Session: a.Session}
	var chains [][]*x509.Certificate
	cert, err := session.WithCard(ctx, a.Session, r, func(c *piv.Card) (*x509.Certificate, error) {
		c.SetPINPrompt(prompt.Ask)
		cert, cs, err := c.Authenticate(ctx, slot, verify)
		if err == nil && cak && !slices.ContainsFunc(cert.UnknownExtKeyUsage, piv.OIDCardAuth.Equal) {
			return nil, clierr.Explain("PKI-CAK: the 9E certificate does not assert id-PIV-cardAuth", piv.ErrCardNotAuthenticated)
		}
		chains = cs
		return cert, err
	})
	if err != nil {
		return prompt.Explain(err)
	}
	if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s: the card holds the key of %s, issued by %s\n", mechanism, cert.Subject, cert.Issuer); err != nil {
		return err
	}
	return a.reportRevocation(cmd, chains, rev)
}

func (a *App) checkSignaturesCmd() *cobra.Command {
	var rootsPath, intermediatesPath string
	var rf *revocationFlags

	cmd := &cobra.Command{
		Use:   "signatures",
		Short: "check the issuer's signatures: the CHUID's, the Security Object's, and each biometric's",
		Long: "The Security Object's hashes are checked against the objects they hash, and each " +
			"biometric record's signature against the CHUID's signer, SP 800-76-2 §9.3. Those objects are " +
			"guarded by the PIN, which is asked for, or read from PIV_PIN.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			verify, err := pki.VerifyOptions(rootsPath, intermediatesPath)
			if err != nil {
				return err
			}
			return a.runCheckSignatures(cmd, verify, rf.options(a))
		},
	}

	cmd.Flags().StringVar(&rootsPath, "roots", "", "the trust anchors, as PEM certificates in FILE")
	_ = cmd.MarkFlagRequired("roots")
	cmd.Flags().StringVar(&intermediatesPath, "intermediates", "", "intermediate CA certificates, as PEM in FILE")
	rf = bindRevocationFlags(cmd)
	return cmd
}

type checkResult struct {
	render.SignatureStatus
	object  string
	present bool
	hashes  []string
}

func (c *checkResult) summary() string {
	switch {
	case !c.present:
		return "none"
	case c.Valid && len(c.hashes) > 0:
		return c.SignatureStatus.String() + "; hashes match " + strings.Join(c.hashes, ", ")
	}
	return c.SignatureStatus.String()
}

func (a *App) runCheckSignatures(cmd *cobra.Command, verify x509.VerifyOptions, rev pki.RevocationOptions) error {
	ctx := cmd.Context()
	prompt := session.PINPrompt{Session: a.Session}
	var chains [][]*x509.Certificate
	var results []*checkResult
	var failed error
	record := func(object string, present bool, signer *x509.Certificate, err error) *checkResult {
		r := &checkResult{object: object, present: present}
		switch {
		case err != nil:
			r.Error, failed = err.Error(), errors.Join(failed, err)
		case present:
			r.Valid, r.Signer = true, signer.Subject.String()
		}
		results = append(results, r)
		return r
	}

	err := a.Session.OnCard(ctx, func(c *piv.Card) error {
		chuid, err := c.CHUID(ctx)
		if errors.Is(err, piv.ErrNotFound) {
			return clierr.Explain("the card holds no CHUID, whose signer signs the rest", err)
		}
		if err != nil {
			return fmt.Errorf("the CHUID: %w", err)
		}
		signer, cs, err := chuid.VerifySignature(verify)
		chains = cs
		if err != nil {
			return err
		}
		record("CHUID", true, signer, nil)
		if err := session.VerifyPrimary(ctx, c, &prompt); err != nil {
			return prompt.Explain(err)
		}
		checkSecurityObject(ctx, c, signer, record)
		for _, m := range modalities {
			raw, err := m.read(ctx, c)
			switch {
			case errors.Is(err, piv.ErrNotFound):
				record(m.name, false, nil, nil)
				continue
			case err != nil:
				return err
			}
			s, err := m.verify(raw, *chuid, verify)
			record(m.name, true, s, err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	s := sheet.New(cmd.OutOrStdout())
	s.Header("object", "signature")
	for _, r := range results {
		s.Row(r.object, r.summary())
	}
	if err := s.Flush(); err != nil {
		return err
	}
	if failed != nil {
		return failed
	}
	return a.reportRevocation(cmd, chains, rev)
}

func checkSecurityObject(ctx context.Context, c *piv.Card, signer *x509.Certificate, record func(string, bool, *x509.Certificate, error) *checkResult) {
	so, err := c.Get[piv.SecurityObject](ctx)
	switch {
	case errors.Is(err, piv.ErrNotFound):
		record("Security Object", false, nil, nil)
	case err != nil:
		record("Security Object", true, nil, err)
	default:
		h, hashes, err := so.VerifySignature(signer)
		var checked []piv.Tag
		if err == nil {
			checked, err = c.VerifyObjectHashes(ctx, h, hashes)
		}
		r := record("Security Object", true, signer, err)
		for _, t := range checked {
			r.hashes = append(r.hashes, render.ObjectName(t))
		}
	}
}

func (a *App) authenticateSymmetric(cmd *cobra.Command, explicitAlg piv.Algorithm) error {
	ctx := cmd.Context()
	key, err := a.Session.HexKey("PIV_CARD_AUTH_KEY", "card authentication key")
	defer clear(key)
	if err != nil {
		return err
	}
	algs, err := session.SymmetricAlgorithms(explicitAlg, "card authentication key", key)
	if err != nil {
		return err
	}
	var alg piv.Algorithm
	err = a.Session.OnCard(ctx, func(c *piv.Card) error {
		alg, err = session.TryAlgorithms(algs, func(a piv.Algorithm) error { return c.AuthenticateSymmetric(ctx, a, key) })
		switch {
		case errors.Is(err, piv.ErrCardNotAuthenticated):
			return clierr.Explain("SYM-CAK: the card's answer does not check out with that key", err)
		case errors.Is(err, piv.ErrIncorrectP1P2), errors.Is(err, piv.ErrIncorrectData):
			return clierr.Explain("the card has no symmetric card authentication key of that algorithm; set --sym-algorithm", err)
		}
		return err
	})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "SYM-CAK: the card holds the symmetric card authentication key (%v); FIPS 201-3 deprecates it\n", alg)
	return err
}

func (a *App) authenticateSM(cmd *cobra.Command, verify x509.VerifyOptions, rev pki.RevocationOptions) error {
	ctx := cmd.Context()
	r, err := a.Session.PickReader(ctx)
	if err != nil {
		return err
	}
	s, err := session.WithCard(ctx, a.Session, r, func(c *piv.Card) (*piv.SecureSession, error) {
		return c.SecureMessaging(ctx, &piv.SecureMessagingOptions{Verify: verify})
	})
	if err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	if _, err := fmt.Fprintf(out, "SM-AUTH: the card holds the secure messaging key its CVC vouches for, under %s, issued by %s\n",
		s.Signer.Subject, s.Signer.Issuer); err != nil {
		return err
	}
	nodes := []sheet.Node{
		sheet.Leaf("card UUID", s.CardUUID().String()+" (the CVC's subject: names the card)"),
		render.DescribeCVC("card's CVC", s.CVC),
	}
	if s.Intermediate != nil {
		nodes = append(nodes, render.DescribeCVC("intermediate CVC", s.Intermediate))
	}
	if err := sheet.WriteTree(out, nodes, a.Verbose); err != nil {
		return err
	}
	return a.reportRevocation(cmd, s.Chains, rev)
}

func (a *App) reportRevocation(cmd *cobra.Command, chains [][]*x509.Certificate, rev pki.RevocationOptions) error {
	res, err := pki.CheckRevocation(cmd.Context(), chains, rev)
	if err != nil {
		return err
	}
	if res.Checked == 0 {
		return nil
	}
	var sources []string
	if res.CRLs > 0 {
		sources = append(sources, fmt.Sprintf("%d CRLs", res.CRLs))
	}
	if res.OCSP > 0 {
		sources = append(sources, fmt.Sprintf("%d OCSP responses", res.OCSP))
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "revocation: none of the %d certificates below the root is revoked, by %s\n",
		res.Checked, strings.Join(sources, " and "))
	return err
}
