package main

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"
	"github.com/smartcard-go/pcsc"
	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
)

// The JSON the reporting commands write with --json. Its fields are the
// command's interface to scripts: they are added to, not changed.

type readerJSON struct {
	Index  int    `json:"index"`
	Reader string `json:"reader"`
	PIV    string `json:"piv,omitempty"`    // the application's version, where there is one
	Status string `json:"status,omitempty"` // why there is none
}

type pinJSON struct {
	Reference string `json:"reference"` // "80", "00"
	Name      string `json:"name"`
	Primary   bool   `json:"primary"`
	Verified  bool   `json:"verified"`
	Blocked   bool   `json:"blocked"`
	Retries   *int   `json:"retries,omitempty"`
}

type certificateJSON struct {
	Slot      string    `json:"slot"`
	Name      string    `json:"name"`
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	Serial    string    `json:"serial"`
	Algorithm string    `json:"algorithm"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	Expired   bool      `json:"expired"`
	PEM       string    `json:"pem,omitempty"`
}

type signatureJSON struct {
	Valid  bool   `json:"valid"`
	Signer string `json:"signer,omitempty"`
	Error  string `json:"error,omitempty"`
}

// fascnJSON is a FASC-N's fields, by the names --json has always given them.
type fascnJSON struct {
	piv.FASCN `json:"-"` // written by MarshalJSON
}

func (f *fascnJSON) String() string { return f.FASCN.String() }

func (f *fascnJSON) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		AgencyCode       string `json:"AgencyCode"`
		SystemCode       string `json:"SystemCode"`
		CredentialNumber string `json:"CredentialNumber"`
		CredentialSeries string `json:"CredentialSeries"`
		CredentialIssue  string `json:"CredentialIssue"`
		PersonIdentifier string `json:"PersonIdentifier"`
		OrgCategory      string `json:"OrgCategory"`
		OrgIdentifier    string `json:"OrgIdentifier"`
		Association      string `json:"Association"`
	}(f.FASCN))
}

type chuidJSON struct {
	CardUUID       string         `json:"card_uuid"`
	CardholderUUID string         `json:"cardholder_uuid,omitempty"`
	FASCN          string         `json:"fascn,omitempty"`        // in hex
	FASCNFields    *fascnJSON     `json:"fascn_fields,omitempty"` // decoded
	Expiry         string         `json:"expiry"`
	Signed         bool           `json:"signed"`
	Signature      *signatureJSON `json:"signature,omitempty"` // with --roots
}

type infoJSON struct {
	Reader         string            `json:"reader"`
	Version        string            `json:"version"`
	AID            string            `json:"aid"`
	Algorithms     []string          `json:"algorithms,omitempty"`
	PINs           []pinJSON         `json:"pins"`
	CHUID          *chuidJSON        `json:"chuid,omitempty"`
	SecurityObject *signatureJSON    `json:"security_object,omitempty"` // with --roots
	Certificates   []certificateJSON `json:"certificates"`
}

type objectJSON struct {
	Tag    string `json:"tag"`
	Name   string `json:"name"`
	Status string `json:"status"` // "present", "empty", "guarded"
	Size   int    `json:"size,omitempty"`
}

func list(ctx context.Context, cmd *cli.Command) error {
	readers, err := pcsc.Readers()
	if errors.Is(err, pcsc.ErrNoReadersAvailable) {
		return report(cmd, []readerJSON{}, func(w io.Writer) error {
			_, err := fmt.Fprintln(w, "no readers attached")
			return err
		})
	}
	if err != nil {
		return err
	}
	rows := make([]readerJSON, 0, len(readers))
	for i, r := range readers {
		app, err := withCard(ctx, cmd, r, func(c *piv.Card) (piv.Application, error) { return c.Application(), nil })
		row := readerJSON{Index: i, Reader: string(r), PIV: app.Version.String()}
		if err != nil {
			row.PIV, row.Status = "", explain(err)
		}
		rows = append(rows, row)
	}
	return report(cmd, rows, func(w io.Writer) error {
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		for _, r := range rows {
			what := "PIV " + r.PIV
			if r.PIV == "" {
				what = r.Status
			}
			_, _ = fmt.Fprintf(tw, "%d\t%s\t%s\n", r.Index, r.Reader, what)
		}
		return tw.Flush()
	})
}

// pinStatuses are the card's PINs, the one asked for first leading.
func pinStatuses(ctx context.Context, c *piv.Card) ([]pinJSON, error) {
	// The Discovery Object says which PINs there are, and which comes first,
	// as Card.PrimaryPIN reads it.
	refs, primary := []piv.Reference{piv.ApplicationPIN}, piv.ApplicationPIN
	d, err := c.Discovery(ctx)
	switch {
	case errors.Is(err, iso7816.ErrFileNotFound):
	case err != nil:
		return nil, err
	case d.GlobalPIN && d.GlobalPINPrimary:
		refs, primary = []piv.Reference{piv.GlobalPIN, piv.ApplicationPIN}, piv.GlobalPIN
	case d.GlobalPIN:
		refs = []piv.Reference{piv.ApplicationPIN, piv.GlobalPIN}
	}
	out := make([]pinJSON, 0, len(refs))
	for _, ref := range refs {
		st, err := c.VerificationStatus(ctx, ref)
		if err != nil {
			return nil, err
		}
		p := pinJSON{
			Reference: fmt.Sprintf("%02X", byte(ref)),
			Name:      strings.TrimSuffix(ref.String(), fmt.Sprintf(" (%02X)", byte(ref))),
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

func (p pinJSON) String() string {
	switch {
	case p.Verified:
		return p.Name + " (verified)"
	case p.Blocked:
		return p.Name + " (blocked)"
	}
	return fmt.Sprintf("%s (%d tries left)", p.Name, *p.Retries)
}

func pinStatus(ctx context.Context, cmd *cli.Command) error {
	return onCard(ctx, cmd, func(c *piv.Card) error {
		pins, err := pinStatuses(ctx, c)
		if err != nil {
			return err
		}
		return report(cmd, pins, func(w io.Writer) error {
			tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
			for _, p := range pins {
				first := ""
				if p.Primary && len(pins) > 1 {
					first = " (asked for first)"
				}
				status := strings.TrimSuffix(strings.TrimPrefix(p.String(), p.Name+" ("), ")")
				_, _ = fmt.Fprintf(tw, "%s (%s)%s\t%s\n", p.Name, p.Reference, first, status)
			}
			return tw.Flush()
		})
	})
}

// certificateOf describes a slot's certificate.
func certificateOf(c *piv.Card, s piv.Slot, cert *x509.Certificate, withPEM bool) certificateJSON {
	alg := cert.PublicKeyAlgorithm.String()
	if k, err := c.KeyFor(s, cert.PublicKey); err == nil {
		alg = k.Algorithm().String()
	}
	j := certificateJSON{
		Slot:      fmt.Sprintf("%02X", byte(s)),
		Name:      strings.TrimSuffix(strings.TrimPrefix(s.String(), fmt.Sprintf("%02X (", byte(s))), ")"),
		Subject:   cert.Subject.String(),
		Issuer:    cert.Issuer.String(),
		Serial:    cert.SerialNumber.Text(16),
		Algorithm: alg,
		NotBefore: cert.NotBefore.UTC(),
		NotAfter:  cert.NotAfter.UTC(),
		Expired:   time.Now().After(cert.NotAfter),
	}
	if withPEM {
		j.PEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	}
	return j
}

func infoCommand() *cli.Command {
	return &cli.Command{
		Name:  "info",
		Usage: "show what a card holds, with no PIN: version, PINs, CHUID and each slot's certificate",
		Description: "With --roots, it also checks that the CHUID's signature holds, and the Security " +
			"Object's: piv card verify checks the objects the Security Object hashes, with the PIN.",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "roots", Usage: "check the issuer's signatures against the trust anchors, PEM certificates in `FILE`"},
		},
		Action: info,
	}
}

func info(ctx context.Context, cmd *cli.Command) error {
	var verify *x509.VerifyOptions
	if path := cmd.String("roots"); path != "" {
		roots, err := certPool(path)
		if err != nil {
			return err
		}
		verify = &x509.VerifyOptions{Roots: roots}
	}
	r, err := pickReader(ctx, cmd)
	if err != nil {
		return err
	}
	_, err = withCard(ctx, cmd, r, func(c *piv.Card) (struct{}, error) {
		in, err := describe(ctx, r, c, verify)
		if err != nil {
			return struct{}{}, err
		}
		return struct{}{}, report(cmd, &in, in.write)
	})
	return err
}

// describe gathers what the card's PIV application holds that no PIN guards.
func describe(ctx context.Context, r pcsc.Reader, c *piv.Card, verify *x509.VerifyOptions) (infoJSON, error) {
	app := c.Application()
	in := infoJSON{Reader: string(r), Version: app.Version.String(), AID: hex.EncodeToString(app.AID), Certificates: []certificateJSON{}}
	for _, a := range app.Algorithms {
		in.Algorithms = append(in.Algorithms, a.String())
	}
	var err error
	if in.PINs, err = pinStatuses(ctx, c); err != nil {
		return in, err
	}
	ch, err := c.CHUID(ctx)
	switch {
	case errors.Is(err, iso7816.ErrFileNotFound):
	case err != nil:
		return in, fmt.Errorf("the CHUID: %w", err)
	default:
		in.CHUID = &chuidJSON{CardUUID: ch.CardUUID.String(), Expiry: ch.Expiry.Format(time.DateOnly), Signed: ch.Signature != nil}
		if !slices.Equal(ch.FASCN, make([]byte, len(ch.FASCN))) {
			in.CHUID.FASCN = hex.EncodeToString(ch.FASCN)
			if f, err := piv.ParseFASCN(ch.FASCN); err == nil {
				in.CHUID.FASCNFields = &fascnJSON{f}
			}
		}
		if ch.CardholderUUID != [16]byte{} {
			in.CHUID.CardholderUUID = ch.CardholderUUID.String()
		}
		if verify != nil {
			in.CHUID.Signature, in.SecurityObject = signatures(ctx, c, ch, *verify)
		}
	}
	for sc, err := range c.Certificates(ctx) {
		if err != nil {
			return in, fmt.Errorf("slot %v: %w", sc.Slot, err)
		}
		in.Certificates = append(in.Certificates, certificateOf(c, sc.Slot, sc.Certificate, false))
	}
	return in, nil
}

// signatures checks the CHUID's signature and the Security Object's, where
// the card has one: the signatures alone, which need no PIN.
func signatures(ctx context.Context, c *piv.Card, ch *piv.CHUID, verify x509.VerifyOptions) (chuid, so *signatureJSON) {
	signer, _, err := ch.VerifySignature(verify)
	if err != nil {
		return &signatureJSON{Error: err.Error()}, nil
	}
	chuid = &signatureJSON{Valid: true, Signer: signer.Subject.String()}
	obj, err := c.Get[piv.SecurityObject](ctx)
	switch {
	case errors.Is(err, iso7816.ErrFileNotFound):
		return chuid, nil
	case err != nil:
		return chuid, &signatureJSON{Error: err.Error()}
	}
	if _, _, err := obj.VerifySignature(signer); err != nil {
		return chuid, &signatureJSON{Error: err.Error()}
	}
	return chuid, &signatureJSON{Valid: true, Signer: signer.Subject.String()}
}

func (s *signatureJSON) String() string {
	if s.Valid {
		return "signed by " + s.Signer
	}
	return "does not hold: " + strings.TrimPrefix(s.Error, "piv: ")
}

// write writes the description as two tables: the card's facts, then its
// certificates.
func (in *infoJSON) write(w io.Writer) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintf(tw, "reader\t%s\n", in.Reader)
	_, _ = fmt.Fprintf(tw, "version\t%s\n", in.Version)
	_, _ = fmt.Fprintf(tw, "AID\t%s\n", strings.ToUpper(in.AID))
	if len(in.Algorithms) > 0 {
		_, _ = fmt.Fprintf(tw, "algorithms\t%s\n", strings.Join(in.Algorithms, ", "))
	}
	pins := make([]string, len(in.PINs))
	for i, p := range in.PINs {
		pins[i] = p.String()
	}
	_, _ = fmt.Fprintf(tw, "PIN\t%s\n", strings.Join(pins, ", "))
	if ch := in.CHUID; ch == nil {
		_, _ = fmt.Fprint(tw, "CHUID\tnone\n")
	} else {
		s := fmt.Sprintf("card %s, expires %s", ch.CardUUID, ch.Expiry)
		if ch.Signed {
			s += ", signed"
		}
		_, _ = fmt.Fprintf(tw, "CHUID\t%s\n", s)
		if ch.FASCNFields != nil {
			_, _ = fmt.Fprintf(tw, "  FASC-N\t%s\n", ch.FASCNFields)
		}
		if ch.Signature != nil {
			_, _ = fmt.Fprintf(tw, "  signature\t%s\n", ch.Signature)
		}
	}
	if in.SecurityObject != nil {
		_, _ = fmt.Fprintf(tw, "Security Object\t%s\n", in.SecurityObject)
	}
	if len(in.Certificates) == 0 {
		_, _ = fmt.Fprint(tw, "certificates\tnone\n")
	}
	if err := tw.Flush(); err != nil || len(in.Certificates) == 0 {
		return err
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	tw = tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	for i := range in.Certificates {
		c := &in.Certificates[i]
		expiry := "expires " + c.NotAfter.Format(time.DateOnly)
		if c.Expired {
			expiry = "expired " + c.NotAfter.Format(time.DateOnly)
		}
		_, _ = fmt.Fprintf(tw, "%s (%s)\t%s\t%s\t%s\n", c.Slot, c.Name, c.Subject, c.Algorithm, expiry)
	}
	return tw.Flush()
}

func cert(ctx context.Context, cmd *cli.Command) error {
	slot, err := slotArg(cmd)
	if err != nil {
		return err
	}
	return onCard(ctx, cmd, func(c *piv.Card) error {
		cert, err := c.Certificate(ctx, slot)
		if errors.Is(err, iso7816.ErrFileNotFound) {
			return explained{msg: fmt.Sprintf("slot %v holds no certificate", slot), err: err}
		}
		if err != nil {
			return err
		}
		return report(cmd, certificateOf(c, slot, cert, true), func(w io.Writer) error {
			return pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
		})
	})
}

func objectList(ctx context.Context, cmd *cli.Command) error {
	type row struct {
		tag  tlv.Tag
		name string
	}
	var rows []row
	for name, tag := range objects {
		rows = append(rows, row{tag, name})
	}
	slices.SortFunc(rows, func(a, b row) int { return strings.Compare(a.name, b.name) })
	for s := range piv.Slots() {
		tag, _ := s.CertificateObject()
		rows = append(rows, row{tag, "certificate " + s.String()})
	}
	return onCard(ctx, cmd, func(c *piv.Card) error {
		out := []objectJSON{}
		for _, r := range rows {
			value, err := c.Object(ctx, r.tag)
			o := objectJSON{Tag: r.tag.String(), Name: r.name}
			switch {
			case errors.Is(err, iso7816.ErrSecurityNotSatisfied):
				o.Status = "guarded"
			case errors.Is(err, piv.ErrEmpty):
				o.Status = "empty"
			case errors.Is(err, iso7816.ErrFileNotFound):
				continue
			case err != nil:
				return err
			default:
				o.Status, o.Size = "present", len(value)
			}
			out = append(out, o)
		}
		return report(cmd, out, func(w io.Writer) error {
			tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
			for _, o := range out {
				what := map[string]string{"guarded": "the PIN guards it", "empty": "empty"}[o.Status]
				if o.Status == "present" {
					what = fmt.Sprintf("%d bytes", o.Size)
				}
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\n", o.Tag, o.Name, what)
			}
			return tw.Flush()
		})
	})
}
