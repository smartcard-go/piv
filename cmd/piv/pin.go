package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/smartcard-go/iso7816"
	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
)

// pinFlags choose the PIN a command is about, where the card has two.
var pinFlags = []cli.Flag{
	&cli.BoolFlag{Name: "global", Usage: "the Global PIN, rather than the one the card puts first"},
	&cli.BoolFlag{Name: "application", Usage: "the application PIN, rather than the one the card puts first"},
}

func pinCommand() *cli.Command {
	return &cli.Command{
		Name:  "pin",
		Usage: "the cardholder's PINs: status, verify, change and unblock",
		Description: "Each command is about the PIN the card's Discovery Object puts first, unless " +
			"--global or --application names one. A PIN is asked for without echo, or read from " +
			"PIV_PIN, and a new one from PIV_NEW_PIN.",
		Commands: []*cli.Command{
			{Name: "status", Usage: "show whether each PIN is verified, and the tries left", Action: pinStatus},
			{Name: "verify", Usage: "present a PIN to the card", Flags: pinFlags, Action: pinVerify},
			{Name: "change", Usage: "change a PIN, given the current one", Flags: pinFlags, Action: pinChange},
			{
				Name:   "unblock",
				Usage:  "set a new application PIN with the PUK (PIV_PUK), unblocking it",
				Action: pinUnblock,
			},
		},
	}
}

func pukCommand() *cli.Command {
	return &cli.Command{
		Name:  "puk",
		Usage: "the PIN Unblocking Key",
		Commands: []*cli.Command{{
			Name: "change",
			Usage: "change the PUK, given the current one: exactly 8 bytes, read from PIV_PUK and " +
				"PIV_NEW_PUK or asked for",
			Action: pukChange,
		}},
	}
}

// chosenPIN is the PIN --global or --application names, or else the card's
// primary one.
func chosenPIN(ctx context.Context, cmd *cli.Command, c *piv.Card) (piv.Reference, error) {
	switch {
	case cmd.Bool("global") && cmd.Bool("application"):
		return 0, errors.New("--global and --application name different PINs")
	case cmd.Bool("global"):
		return piv.GlobalPIN, nil
	case cmd.Bool("application"):
		return piv.ApplicationPIN, nil
	}
	return c.PrimaryPIN(ctx)
}

// explainPIN says what a failed PIN means, in words.
func explainPIN(ref piv.Reference, err error) error {
	switch s, _ := errors.AsType[iso7816.Status](err); {
	case errors.Is(err, iso7816.ErrVerificationFailed):
		n, _ := s.RetriesLeft()
		return fmt.Errorf("wrong %v: %d tries left", ref, n)
	case errors.Is(err, iso7816.ErrAuthenticationBlocked) && ref == piv.ApplicationPIN:
		return fmt.Errorf("the %v is blocked: set a new one with piv pin unblock", ref)
	case errors.Is(err, iso7816.ErrAuthenticationBlocked):
		return fmt.Errorf("the %v is blocked", ref)
	case errors.Is(err, iso7816.ErrReferenceDataNotFound):
		return fmt.Errorf("the card has no %v", ref)
	case errors.Is(err, iso7816.ErrIncorrectData):
		return fmt.Errorf("the card does not accept the new %v", ref)
	}
	return err
}

func pinStatus(ctx context.Context, cmd *cli.Command) error {
	return onCard(ctx, cmd, func(c *piv.Card) error { return writePINStatus(ctx, cmd.Root().Writer, c) })
}

func writePINStatus(ctx context.Context, w io.Writer, c *piv.Card) error {
	refs := []piv.Reference{piv.ApplicationPIN}
	if d, err := c.Discovery(ctx); err == nil && d.GlobalPIN {
		refs = append(refs, piv.GlobalPIN)
	}
	primary, err := c.PrimaryPIN(ctx)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	for _, ref := range refs {
		st, err := c.VerificationStatus(ctx, ref)
		if err != nil {
			return err
		}
		first := ""
		if ref == primary && len(refs) > 1 {
			first = " (asked for first)"
		}
		_, _ = fmt.Fprintf(tw, "%v%s\t%s\n", ref, first, describeStatus(st))
	}
	return tw.Flush()
}

func describeStatus(st piv.VerificationStatus) string {
	switch {
	case st.Verified:
		return "verified"
	case st.Blocked:
		return "blocked"
	}
	return fmt.Sprintf("%d tries left", st.Retries)
}

func pinVerify(ctx context.Context, cmd *cli.Command) error {
	return onCard(ctx, cmd, func(c *piv.Card) error {
		ref, err := chosenPIN(ctx, cmd, c)
		if err != nil {
			return err
		}
		pin, err := secret("PIV_PIN", fmt.Sprintf("%v: ", ref))
		if err != nil {
			return err
		}
		defer clear(pin)
		if err := c.Verify(ctx, ref, pin); err != nil {
			return explainPIN(ref, err)
		}
		_, err = fmt.Fprintf(cmd.Root().Writer, "%v verified\n", ref)
		return err
	})
}

func pinChange(ctx context.Context, cmd *cli.Command) error {
	return onCard(ctx, cmd, func(c *piv.Card) error {
		ref, err := chosenPIN(ctx, cmd, c)
		if err != nil {
			return err
		}
		return change(ctx, cmd, c, ref, "PIV_PIN", "PIV_NEW_PIN")
	})
}

func pukChange(ctx context.Context, cmd *cli.Command) error {
	return onCard(ctx, cmd, func(c *piv.Card) error {
		return change(ctx, cmd, c, piv.PUK, "PIV_PUK", "PIV_NEW_PUK")
	})
}

func change(ctx context.Context, cmd *cli.Command, c *piv.Card, ref piv.Reference, currentEnv, nextEnv string) error {
	current, err := secret(currentEnv, fmt.Sprintf("current %v: ", ref))
	if err != nil {
		return err
	}
	defer clear(current)
	next, err := newSecret(nextEnv, fmt.Sprintf("new %v: ", ref))
	if err != nil {
		return err
	}
	defer clear(next)
	if err := c.ChangeReferenceData(ctx, ref, current, next); err != nil {
		return explainPIN(ref, err)
	}
	_, err = fmt.Fprintf(cmd.Root().Writer, "%v changed\n", ref)
	return err
}

func pinUnblock(ctx context.Context, cmd *cli.Command) error {
	return onCard(ctx, cmd, func(c *piv.Card) error {
		puk, err := secret("PIV_PUK", fmt.Sprintf("%v: ", piv.PUK))
		if err != nil {
			return err
		}
		defer clear(puk)
		pin, err := newSecret("PIV_NEW_PIN", fmt.Sprintf("new %v: ", piv.ApplicationPIN))
		if err != nil {
			return err
		}
		defer clear(pin)
		if err := c.ResetRetryCounter(ctx, puk, pin); err != nil {
			return explainPIN(piv.PUK, err)
		}
		_, err = fmt.Fprintf(cmd.Root().Writer, "%v set and unblocked\n", piv.ApplicationPIN)
		return err
	})
}

// onCard runs fn on the PIV application of the reader the command picks, in
// one transaction.
func onCard(ctx context.Context, cmd *cli.Command, fn func(*piv.Card) error) error {
	r, err := pickReader(ctx, cmd)
	if err != nil {
		return err
	}
	_, err = withCard(ctx, r, func(c *piv.Card) (struct{}, error) { return struct{}{}, fn(c) })
	return err
}
