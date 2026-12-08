package main

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/pcsc"
	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
)

func listCommand() *cli.Command {
	return &cli.Command{
		Name:   "list",
		Usage:  "list the readers, and the PIV application in each",
		Action: list,
	}
}

func infoCommand() *cli.Command {
	return &cli.Command{
		Name:   "info",
		Usage:  "show a card's PIV application: version, PINs, CHUID and certificates",
		Action: info,
	}
}

func certCommand() *cli.Command {
	return &cli.Command{
		Name:        "cert",
		Usage:       "the certificate in a slot: get, put and delete",
		Description: slotHelp,
		Commands: []*cli.Command{
			{
				Name:      "get",
				Usage:     "write the certificate in SLOT as PEM",
				ArgsUsage: "SLOT",
				Arguments: []cli.Argument{&cli.StringArg{Name: "slot"}},
				Action:    cert,
			},
			{
				Name:      "put",
				Usage:     "put the PEM or DER certificate in FILE in SLOT",
				ArgsUsage: "SLOT FILE",
				Arguments: []cli.Argument{&cli.StringArg{Name: "slot"}, &cli.StringArg{Name: "file"}},
				Flags: append([]cli.Flag{
					&cli.BoolFlag{Name: "compress", Usage: "compress it with gzip, for a certificate too large for the card"},
				}, administrationFlags...),
				Action: certPut,
			},
			{
				Name:      "delete",
				Usage:     "empty SLOT's certificate object",
				ArgsUsage: "SLOT",
				Arguments: []cli.Argument{&cli.StringArg{Name: "slot"}},
				Flags:     administrationFlags,
				Action:    certDelete,
			},
		},
	}
}

// withCard connects to the card in r and runs fn on its PIV application, in
// one transaction, so that no other application changes the card meanwhile.
func withCard[T any](ctx context.Context, r pcsc.Reader, fn func(*piv.Card) (T, error)) (T, error) {
	var zero T
	conn, err := r.Connect(ctx)
	if err != nil {
		return zero, err
	}
	v, err := conn.Do(ctx, func(tx *pcsc.Tx) (T, error) {
		card, err := piv.Select(ctx, tx)
		if err != nil {
			return zero, err
		}
		return fn(card)
	})
	return v, errors.Join(err, conn.Close())
}

// pickReader is the reader --reader names, or else the first whose card has a
// PIV application.
func pickReader(ctx context.Context, cmd *cli.Command) (pcsc.Reader, error) {
	if name := cmd.String("reader"); name != "" {
		return pcsc.Reader(name), nil
	}
	readers, err := pcsc.Readers()
	if errors.Is(err, pcsc.ErrNoReadersAvailable) {
		return "", errors.New("no readers attached")
	}
	if err != nil {
		return "", err
	}
	for _, r := range readers {
		if _, err := withCard(ctx, r, func(*piv.Card) (struct{}, error) { return struct{}{}, nil }); err == nil {
			return r, nil
		}
	}
	return "", errors.New("no reader holds a card with a PIV application")
}

// explain says what went wrong in a reader in words, where the error has a
// common cause.
func explain(err error) string {
	switch {
	case errors.Is(err, pcsc.ErrNoSmartcard):
		return "no card"
	case errors.Is(err, iso7816.ErrFileNotFound):
		return "no PIV application"
	case errors.Is(err, pcsc.ErrSharingViolation):
		return "another application holds the card exclusively"
	case errors.Is(err, pcsc.ErrUnresponsiveCard):
		return "a card is in the reader but does not answer"
	}
	return err.Error()
}

func list(ctx context.Context, cmd *cli.Command) error {
	out := cmd.Root().Writer
	readers, err := pcsc.Readers()
	if errors.Is(err, pcsc.ErrNoReadersAvailable) {
		_, err := fmt.Fprintln(out, "no readers attached")
		return err
	}
	if err != nil {
		return err
	}
	for _, r := range readers {
		app, err := withCard(ctx, r, func(c *piv.Card) (piv.Application, error) { return c.Application(), nil })
		what := "PIV " + app.Version.String()
		if err != nil {
			what = explain(err)
		}
		if _, err := fmt.Fprintf(out, "%s: %s\n", r, what); err != nil {
			return err
		}
	}
	return nil
}

func info(ctx context.Context, cmd *cli.Command) error {
	r, err := pickReader(ctx, cmd)
	if err != nil {
		return err
	}
	_, err = withCard(ctx, r, func(c *piv.Card) (struct{}, error) {
		return struct{}{}, describe(ctx, cmd.Root().Writer, r, c)
	})
	return err
}

// describe writes what the card's PIV application holds that no PIN guards:
// its facts as one table, then its certificates as another.
func describe(ctx context.Context, w io.Writer, r pcsc.Reader, c *piv.Card) error {
	var certs []piv.SlotCertificate
	var certErr error
	for sc, err := range c.Certificates(ctx) {
		if err != nil {
			certErr = fmt.Errorf("slot %v: %w", sc.Slot, err)
			break
		}
		certs = append(certs, sc)
	}

	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	app := c.Application()
	_, _ = fmt.Fprintf(tw, "reader\t%s\n", r)
	_, _ = fmt.Fprintf(tw, "version\t%v\n", app.Version)
	_, _ = fmt.Fprintf(tw, "AID\t%X\n", app.AID)
	if len(app.Algorithms) > 0 {
		names := make([]string, len(app.Algorithms))
		for i, a := range app.Algorithms {
			names[i] = a.String()
		}
		_, _ = fmt.Fprintf(tw, "algorithms\t%s\n", strings.Join(names, ", "))
	}
	_, _ = fmt.Fprintf(tw, "PIN\t%s\n", pins(ctx, c))
	_, _ = fmt.Fprintf(tw, "CHUID\t%s\n", chuid(ctx, c))
	if len(certs) == 0 && certErr == nil {
		_, _ = fmt.Fprintf(tw, "certificates\tnone\n")
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if len(certs) == 0 && certErr == nil {
		return nil
	}

	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	tw = tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	for _, sc := range certs {
		cert := sc.Certificate
		_, _ = fmt.Fprintf(tw, "%v\t%s, expires %s\n", sc.Slot, cert.Subject, cert.NotAfter.Format("2006-01-02"))
	}
	if certErr != nil {
		_, _ = fmt.Fprintf(tw, "%v\n", certErr)
	}
	return tw.Flush()
}

// pins names the card's PINs, the one asked for first leading, with what
// each one's status is.
func pins(ctx context.Context, c *piv.Card) string {
	refs := []piv.Reference{piv.ApplicationPIN}
	if d, err := c.Discovery(ctx); err == nil && d.GlobalPIN {
		refs = []piv.Reference{piv.ApplicationPIN, piv.GlobalPIN}
		if d.GlobalPINPrimary {
			refs = []piv.Reference{piv.GlobalPIN, piv.ApplicationPIN}
		}
	}
	parts := make([]string, len(refs))
	for i, ref := range refs {
		name := strings.TrimSuffix(ref.String(), fmt.Sprintf(" (%02X)", byte(ref)))
		st, err := c.VerificationStatus(ctx, ref)
		if err != nil {
			parts[i] = name
			continue
		}
		parts[i] = fmt.Sprintf("%s (%s)", name, describeStatus(st))
	}
	return strings.Join(parts, ", ")
}

func chuid(ctx context.Context, c *piv.Card) string {
	ch, err := c.CHUID(ctx)
	switch {
	case errors.Is(err, iso7816.ErrFileNotFound):
		return "none"
	case err != nil:
		return err.Error()
	}
	s := fmt.Sprintf("card %s, expires %s", ch.CardUUID, ch.Expiry.Format("2006-01-02"))
	if ch.Signature != nil {
		s += ", signed"
	}
	return s
}

func cert(ctx context.Context, cmd *cli.Command) error {
	var slot piv.Slot
	if err := slot.UnmarshalText([]byte(cmd.StringArg("slot"))); err != nil {
		return err
	}
	r, err := pickReader(ctx, cmd)
	if err != nil {
		return err
	}
	c, err := withCard(ctx, r, func(card *piv.Card) (*pem.Block, error) {
		cert, err := card.Certificate(ctx, slot)
		if errors.Is(err, iso7816.ErrFileNotFound) {
			return nil, fmt.Errorf("slot %v holds no certificate", slot)
		}
		if err != nil {
			return nil, err
		}
		return &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}, nil
	})
	if err != nil {
		return err
	}
	return pem.Encode(cmd.Root().Writer, c)
}
