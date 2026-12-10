package cli

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/smartcard-go/pcsc"
	"github.com/spf13/cobra"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/biometric"
	"github.com/smartcard-go/piv/cmd/piv/internal/pki"
	"github.com/smartcard-go/piv/cmd/piv/internal/render"
	"github.com/smartcard-go/piv/cmd/piv/internal/session"
)

func (a *App) infoCmd() *cobra.Command {
	var rootsPath string
	cmd := &cobra.Command{
		Use:   "info",
		Short: "show what the card holds; no PIN needed",
		Long: "The card's PINs and fingers, with the tries left; each slot's certificate; and its CHUID. " +
			"With --roots, it also checks that the CHUID's signature holds, and the Security " +
			"Object's: piv check signatures checks the objects the Security Object hashes too, with the PIN.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			var verify *x509.VerifyOptions
			if rootsPath != "" {
				roots, err := pki.CertPool(rootsPath)
				if err != nil {
					return err
				}
				verify = &x509.VerifyOptions{Roots: roots}
			}
			r, err := a.Session.PickReader(ctx)
			if err != nil {
				return err
			}
			in, err := session.WithCard(ctx, a.Session, r, func(c *piv.Card) (render.InfoJSON, error) {
				return gatherInfo(ctx, r, c, verify)
			})
			if err != nil {
				return err
			}
			return a.Report(&in, func(w io.Writer) error { return render.WriteInfo(w, &in, a.Verbose) })
		},
	}
	cmd.Flags().StringVar(&rootsPath, "roots", "", "check the issuer's signatures against the trust anchors, PEM certificates in FILE")
	markPEMFlag(cmd, "roots")
	return cmd
}

func gatherInfo(ctx context.Context, r pcsc.Reader, c *piv.Card, verify *x509.VerifyOptions) (render.InfoJSON, error) {
	app := c.Application()
	in := render.InfoJSON{
		Reader:       string(r),
		Version:      app.Version.String(),
		AID:          hex.EncodeToString(app.AID),
		Certificates: []render.CertificateJSON{},
	}
	for _, alg := range app.Algorithms {
		in.Algorithms = append(in.Algorithms, alg.String())
	}
	var err error
	if in.PINs, err = pinStatuses(ctx, c); err != nil {
		return in, err
	}
	if in.Fingers, err = fingerStatuses(ctx, c); err != nil {
		return in, err
	}
	ch, err := c.CHUID(ctx)
	switch {
	case errors.Is(err, piv.ErrNotFound):
	case err != nil:
		return in, fmt.Errorf("the CHUID: %w", err)
	default:
		in.CHUID = &render.CHUIDJSON{
			CardUUID: ch.CardUUID.String(),
			Expiry:   ch.Expiry.Format(time.DateOnly),
			Signed:   ch.Signature != nil,
		}
		if !render.IsZero(ch.FASCN) {
			in.CHUID.FASCN = hex.EncodeToString(ch.FASCN)
			if f, err := piv.ParseFASCN(ch.FASCN); err == nil {
				in.CHUID.FASCNFields = &render.FASCNJSON{FASCN: f}
			}
		}
		if ch.CardholderUUID != [16]byte{} {
			in.CHUID.CardholderUUID = ch.CardholderUUID.String()
		}
		if verify != nil {
			in.CHUID.Signature, in.SecurityObject = checkInfoSignatures(ctx, c, ch, *verify)
		}
	}
	for sc, err := range c.Certificates(ctx) {
		if err != nil {
			return in, fmt.Errorf("slot %v: %w", sc.Slot, err)
		}
		in.Certificates = append(in.Certificates, render.CertificateOf(c, sc.Slot, sc.Certificate, false))
	}
	return in, nil
}

func checkInfoSignatures(ctx context.Context, c *piv.Card, ch *piv.CHUID, verify x509.VerifyOptions) (chuid, so *render.SignatureJSON) {
	signer, _, err := ch.VerifySignature(verify)
	if err != nil {
		return &render.SignatureJSON{Error: err.Error()}, nil
	}
	chuid = &render.SignatureJSON{Valid: true, Signer: signer.Subject.String()}
	obj, err := c.Get[piv.SecurityObject](ctx)
	switch {
	case errors.Is(err, piv.ErrNotFound):
		return chuid, nil
	case err != nil:
		return chuid, &render.SignatureJSON{Error: err.Error()}
	}
	if _, _, err := obj.VerifySignature(signer); err != nil {
		return chuid, &render.SignatureJSON{Error: err.Error()}
	}
	return chuid, &render.SignatureJSON{Valid: true, Signer: signer.Subject.String()}
}

func pinStatuses(ctx context.Context, c *piv.Card) ([]render.PINJSON, error) {
	refs := []piv.Reference{piv.ApplicationPIN}
	d, err := c.Discovery(ctx)
	switch {
	case errors.Is(err, piv.ErrNotFound):
	case err != nil:
		return nil, err
	default:
		refs = d.PINs()
	}
	primary := refs[0]
	out := make([]render.PINJSON, 0, len(refs))
	for _, ref := range refs {
		st, err := c.VerificationStatus(ctx, ref)
		if err != nil {
			return nil, err
		}
		p := render.PINJSON{
			Reference: fmt.Sprintf("%02X", byte(ref)),
			Name:      ref.Name(),
			Primary:   ref == primary,
			Verified:  st.Verified,
			Blocked:   st.Blocked,
		}
		if !st.Verified {
			p.Retries = &st.Retries
		}
		out = append(out, p)
	}
	return out, nil
}

func fingerStatuses(ctx context.Context, c *piv.Card) ([]render.OCCJSON, error) {
	group, err := c.Get[piv.BiometricGroup](ctx)
	if errors.Is(err, piv.ErrNotFound) {
		return []render.OCCJSON{}, nil
	}
	if err != nil {
		return nil, err
	}
	fingers := make([]render.OCCJSON, 0, len(group.BITs))
	for _, value := range group.BITs {
		bit, err := biometric.ParseBIT(value)
		if err != nil {
			return nil, fmt.Errorf("a BIT: %w", err)
		}
		ref := piv.Reference(bit.Reference)
		f := render.OCCJSON{
			Reference: fmt.Sprintf("%02X", bit.Reference),
			Name:      ref.Name(),
			Finger:    bit.Header.Subtype,
		}
		if p := bit.Header.Parameters; p != nil {
			f.Least, f.Most = int(p.Minutiae[0]), int(p.Minutiae[1])
		}
		st, err := c.VerificationStatus(ctx, ref)
		if err != nil {
			return nil, err
		}
		f.Verified, f.Blocked = st.Verified, st.Blocked
		if !st.Verified {
			f.Retries = &st.Retries
		}
		fingers = append(fingers, f)
	}
	return fingers, nil
}
