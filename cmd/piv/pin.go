package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
)

// pinFlags() choose the PIN a command is about, where the card has two.
func pinFlags() []cli.Flag {
	return []cli.Flag{
		&cli.BoolFlag{Name: "global", Usage: "the Global PIN, rather than the one the card puts first"},
		&cli.BoolFlag{Name: "application", Usage: "the application PIN, rather than the one the card puts first"},
	}
}

func pinCommand() *cli.Command {
	return &cli.Command{
		Name:  "pin",
		Usage: "the cardholder's PINs: status, verify, change, unblock and forget",
		Description: "Each command is about the PIN the card's Discovery Object puts first, unless " +
			"--global or --application names one. A PIN is asked for without echo, or read from " +
			"PIV_PIN, and a new one from PIV_NEW_PIN.",
		Commands: []*cli.Command{
			{Name: "status", Usage: "show whether each PIN is verified, and the tries left", Action: pinStatus},
			{Name: "verify", Usage: "present a PIN to the card", Flags: pinFlags(), Action: pinVerify},
			{Name: "change", Usage: "change a PIN, given the current one", Flags: pinFlags(), Action: pinChange},
			{
				Name:   "unblock",
				Usage:  "set a new application PIN with the PUK (PIV_PUK), unblocking it",
				Action: pinUnblock,
			},
			pinForgetCommand(),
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

func pinForgetCommand() *cli.Command {
	return &cli.Command{
		Name:  "forget",
		Usage: "have the card forget that a PIN was verified, so that it is asked for again",
		Description: "VERIFY with P1 FF, SP 800-73-5 part 2 §3.2.1: the PIN's security status is reset, its tries " +
			"left as they are.",
		Flags:  pinFlags(),
		Action: pinForget,
	}
}

// chosenPIN is the PIN --global or --application names, or else the card's
// primary one.
func chosenPIN(ctx context.Context, cmd *cli.Command, c *piv.Card) (piv.Reference, error) {
	switch {
	case cmd.Bool("global") && cmd.Bool("application"):
		return 0, usage("--global and --application name different PINs")
	case cmd.Bool("global"):
		return piv.GlobalPIN, nil
	case cmd.Bool("application"):
		return piv.ApplicationPIN, nil
	}
	return c.PrimaryPIN(ctx)
}

// explainPIN says what a failed PIN means, in words, keeping the cause.
func explainPIN(ref piv.Reference, err error) error {
	say := func(format string, args ...any) error { return explained{msg: fmt.Sprintf(format, args...), err: err} }
	switch r, _ := piv.VerificationStatusOf(err); {
	case errors.Is(err, piv.ErrVerificationFailed):
		if r.Blocked && ref == piv.ApplicationPIN {
			return say("wrong %v, which is now blocked: set a new one with piv pin unblock", ref)
		}
		if r.Blocked {
			return say("wrong %v, which is now blocked", ref)
		}
		return say("wrong %v: %d tries left", ref, r.Retries)
	case errors.Is(err, piv.ErrBlocked) && ref == piv.ApplicationPIN:
		return say("the %v is blocked: set a new one with piv pin unblock", ref)
	case errors.Is(err, piv.ErrBlocked):
		return say("the %v is blocked", ref)
	case errors.Is(err, piv.ErrReferenceDataNotFound):
		return say("the card has no %v", ref)
	case errors.Is(err, piv.ErrIncorrectData):
		return say("the card does not accept the new %v", ref)
	}
	return err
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
		if err := c.VerifyPIN(ctx, ref, pin); err != nil {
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
	replace := func() error { return c.ChangePIN(ctx, ref, current, next) }
	if ref == piv.PUK {
		replace = func() error { return c.ChangePUK(ctx, current, next) }
	}
	if err := replace(); err != nil {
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
		if err := c.UnblockPIN(ctx, puk, pin); err != nil {
			return explainPIN(piv.PUK, err)
		}
		_, err = fmt.Fprintf(cmd.Root().Writer, "%v set and unblocked\n", piv.ApplicationPIN)
		return err
	})
}

func pinForget(ctx context.Context, cmd *cli.Command) error {
	return onCard(ctx, cmd, func(c *piv.Card) error {
		ref, err := chosenPIN(ctx, cmd, c)
		if err != nil {
			return err
		}
		if err := c.ResetSecurityStatus(ctx, ref); err != nil {
			return explainPIN(ref, err)
		}
		_, err = fmt.Fprintf(cmd.Root().Writer, "%v forgotten\n", ref)
		return err
	})
}

// pinPrompt asks for the PIN a key wants, and says what a failure means in
// that PIN's words.
type pinPrompt struct {
	ref   piv.Reference
	asked bool
}

// ask is a piv.PINPrompt: it asks for ref, without echo, or reads PIV_PIN.
func (p *pinPrompt) ask(_ context.Context, ref piv.Reference) ([]byte, error) {
	p.ref, p.asked = ref, true
	return secret("PIV_PIN", fmt.Sprintf("%v: ", ref))
}

func (p *pinPrompt) explain(err error) error {
	if p.asked {
		return explainPIN(p.ref, err)
	}
	return err
}
