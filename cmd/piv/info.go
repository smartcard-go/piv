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
	"strconv"
	"strings"
	"time"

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
	Fingers        []occJSON         `json:"fingers,omitempty"`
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

func readersCommand() *cli.Command {
	return &cli.Command{
		Name:    "readers",
		Aliases: []string{"list"},
		Usage:   "list the readers, and whether each holds a PIV card",
		Action:  list,
	}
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
	rows := readerStatuses(ctx, cmd, readers)
	return report(cmd, rows, func(w io.Writer) error { return writeReaders(w, rows) })
}

// readerStatuses are readers, numbered, each with its card's PIV
// application's version, or why it has none.
func readerStatuses(ctx context.Context, cmd *cli.Command, readers []pcsc.Reader) []readerJSON {
	rows := make([]readerJSON, 0, len(readers))
	for i, r := range readers {
		if cmd.Root().Bool("trace") {
			_, _ = fmt.Fprintf(cmd.Root().ErrWriter, "# looking for a PIV application in %s\n", r)
		}
		app, err := withCard(ctx, cmd, r, func(c *piv.Card) (piv.Application, error) { return c.Application(), nil })
		row := readerJSON{Index: i, Reader: string(r), PIV: app.Version.String()}
		if err != nil {
			row.PIV, row.Status = "", explain(err)
		}
		rows = append(rows, row)
	}
	return rows
}

// writeReaders writes rows as piv readers lists them.
func writeReaders(w io.Writer, rows []readerJSON) error {
	s := newSheet(w)
	s.header("#", "reader", "card")
	for _, r := range rows {
		what := "PIV card" // the version is every PIV card's, 1.0: --json and info have it
		if r.PIV == "" {
			what = r.Status
		}
		s.row(strconv.Itoa(r.Index), r.Reader, what)
	}
	return s.flush()
}

// pinStatuses are the card's PINs, the one asked for first leading.
func pinStatuses(ctx context.Context, c *piv.Card) ([]pinJSON, error) {
	// The Discovery Object says which PINs there are, and which comes first;
	// a card without one has the application PIN alone.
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
	out := make([]pinJSON, 0, len(refs))
	for _, ref := range refs {
		st, err := c.VerificationStatus(ctx, ref)
		if err != nil {
			return nil, err
		}
		p := pinJSON{
			Reference: fmt.Sprintf("%02X", byte(ref)),
			Name:      nameWithoutCode(ref),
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

// certificateOf describes a slot's certificate.
func certificateOf(c *piv.Card, s piv.Slot, cert *x509.Certificate, withPEM bool) certificateJSON {
	alg := cert.PublicKeyAlgorithm.String()
	if k, err := c.KeyFor(s, cert.PublicKey); err == nil {
		alg = k.Algorithm().String()
	}
	j := certificateJSON{
		Slot:      fmt.Sprintf("%02X", byte(s)),
		Name:      nameWithoutCode(s),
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
		Usage: "show what the card holds; no PIN needed",
		Description: "The card's PINs and fingers, with the tries left; each slot's certificate; and its CHUID. " +
			"With --roots, it also checks that the CHUID's signature holds, and the Security " +
			"Object's: piv check signatures checks the objects the Security Object hashes too, with the PIN.",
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
		return struct{}{}, report(cmd, &in, func(w io.Writer) error { return in.write(w, verbose(cmd)) })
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
	if in.Fingers, err = fingerStatuses(ctx, c); err != nil {
		return in, err
	}
	ch, err := c.CHUID(ctx)
	switch {
	case errors.Is(err, piv.ErrNotFound):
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
	case errors.Is(err, piv.ErrNotFound):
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

// write writes the description: the card, what guards it, and its slots.
//
// The AID, the same on every PIV card, and the algorithms the card lists,
// which a card may list but a few of, are shown with verbose.
func (in *infoJSON) write(w io.Writer, verbose bool) error {
	now := time.Now()
	s := newSheet(w)
	s.row("Reader", in.Reader)
	if verbose {
		s.row("PIV AID", strings.ToUpper(in.AID)+" (application version "+in.Version+")")
		if len(in.Algorithms) > 0 {
			s.row("Algorithms listed", strings.Join(in.Algorithms, ", "))
		}
	}
	if ch := in.CHUID; ch == nil {
		s.row("CHUID", "none")
	} else {
		s.row("Card UUID", ch.CardUUID)
		if ch.CardholderUUID != "" {
			s.row("Cardholder UUID", ch.CardholderUUID)
		}
		if ch.FASCNFields != nil {
			s.row("FASC-N", ch.FASCNFields.String())
		}
		about := []string{"not signed"}
		switch {
		case ch.Signature != nil:
			about[0] = ch.Signature.String()
		case ch.Signed:
			about[0] = "signed"
		}
		if t, err := time.Parse(time.DateOnly, ch.Expiry); err == nil {
			about = append([]string{expiry(t, now)}, about...)
		}
		s.row("CHUID", strings.Join(about, "; "))
	}
	if in.SecurityObject != nil {
		s.row("Security Object", in.SecurityObject.String())
	}

	s.section("Access")
	(&accessJSON{PINs: in.PINs, Fingers: in.Fingers}).rows(s)

	s.section("Slots")
	s.header("slot", "purpose", "key", "expires", "subject")
	certs := make(map[string]*certificateJSON, len(in.Certificates))
	for i := range in.Certificates {
		certs[in.Certificates[i].Slot] = &in.Certificates[i]
	}
	for sl := range piv.Slots() {
		ref := fmt.Sprintf("%02X", byte(sl))
		c, ok := certs[ref]
		switch {
		case ok:
			// The subject last: it is as long as the issuer made it.
			s.row(ref, c.Name, c.Algorithm, expiresCell(c.NotAfter, now), c.Subject)
		case slices.Contains(mainSlots, sl):
			// PIV reads a key's algorithm and expiry from its certificate
			// alone: without one, the slot may hold a key or not.
			s.row(ref, nameWithoutCode(sl), "-", "-", "no certificate")
		}
	}
	return s.flush()
}

// mainSlots are the slots info lists even where they are empty: the four
// every card has room for, SP 800-73-5 part 1 table 5.
var mainSlots = []piv.Slot{piv.SlotAuthentication, piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuthentication}
