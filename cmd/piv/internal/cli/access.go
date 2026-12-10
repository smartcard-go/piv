package cli

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/smartcard-go/clikit/cobrax"
	"github.com/spf13/cobra"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/cmd/piv/internal/clierr"
	"github.com/smartcard-go/piv/cmd/piv/internal/render"
	"github.com/smartcard-go/piv/cmd/piv/internal/session"
)

func (a *App) accessCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "access",
		Short: "PINs, PUK, fingers and the administration key",
		Long: "A PIN is asked for without echo, or read from PIV_PIN; a new one from PIV_NEW_PIN, the PUK " +
			"from PIV_PUK and PIV_NEW_PUK, and the administration key, in hex, from PIV_ADMIN_KEY. Where the card " +
			"has a Global PIN too, the commands are about the PIN it asks for first, unless --global or " +
			"--application names one.",
	}
	cmd.AddCommand(
		a.accessStatusCmd(),
		a.accessVerifyPINCmd(),
		a.accessVerifyFingerCmd(),
		a.accessChangePINCmd(),
		a.accessChangePUKCmd(),
		a.accessUnblockPINCmd(),
		a.accessCheckAdminKeyCmd(),
	)
	return cmd
}

func (a *App) accessStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "show each PIN and finger: the tries left, and whether it is verified",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			var st render.AccessJSON
			err := a.Session.OnCard(ctx, func(c *piv.Card) error {
				pins, err := pinStatuses(ctx, c)
				if err != nil {
					return err
				}
				fingers, err := fingerStatuses(ctx, c)
				if err != nil {
					return err
				}
				st = render.AccessJSON{PINs: pins, Fingers: fingers}
				return nil
			})
			if err != nil {
				return err
			}
			return a.Report(&st, func(w io.Writer) error { return render.WriteAccess(w, &st) })
		},
	}
}

func (a *App) accessVerifyPINCmd() *cobra.Command {
	var global, application bool
	cmd := &cobra.Command{
		Use:   "verify-pin",
		Short: "check a PIN with the card, which counts a wrong one against its tries",
		Long: "The card is reset when piv is done with it, as after every command, so the PIN is not " +
			"left verified for another program to use.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if global && application {
				return clierr.Usage("--global and --application name different PINs")
			}
			ctx := cmd.Context()
			var verifiedRef piv.Reference
			err := a.Session.OnCard(ctx, func(c *piv.Card) error {
				ref, err := resolvePIN(ctx, c, global, application)
				if err != nil {
					return err
				}
				pin, err := a.Session.Secret("PIV_PIN", ref.Name()+": ")
				if err != nil {
					return err
				}
				defer clear(pin)
				if err := c.VerifyPIN(ctx, ref, pin); err != nil {
					return session.ExplainPIN(ref, err)
				}
				verifiedRef = ref
				return nil
			})
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(a.Out, "%s verified\n", verifiedRef.Name())
			return err
		},
	}
	bindPINChoiceFlags(cmd, &global, &application)
	return cmd
}

func (a *App) accessVerifyFingerCmd() *cobra.Command {
	finger := newFingerFlag()
	cmd := &cobra.Command{
		Use:   "verify-finger FILE",
		Short: "present a finger's minutiae, from FILE or - for standard input",
		Long: "The minutiae are 3 bytes each, in ISO/IEC 19794-2's compact card format. A verified " +
			"finger stands in for the PIN where the card allows it. Over a contactless interface the card " +
			"takes them under secure messaging alone: add --secure.",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobrax.CompleteArgs(cobrax.CompleteFiles),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := argAt(args, 0)
			if path == "" {
				return clierr.Usage("the minutiae: a FILE, or - for standard input")
			}
			minutiae, err := a.Input(cmd, path)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			err = a.Session.OnCard(ctx, func(c *piv.Card) error {
				if err := c.VerifyFinger(ctx, finger.ref, minutiae); err != nil {
					if r, _ := piv.VerificationStatusOf(err); errors.Is(err, piv.ErrVerificationFailed) {
						return clierr.Explain(fmt.Sprintf("the finger does not match: %d tries left", r.Retries), err)
					}
					return err
				}
				return nil
			})
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(a.Out, "%s verified\n", finger.ref.Name())
			return err
		},
	}
	cmd.Flags().Var(finger, "finger", "the FINGER: primary or secondary")
	_ = cmd.RegisterFlagCompletionFunc("finger", cobrax.CompleteStatic(
		"primary\tprimary finger OCC",
		"secondary\tsecondary finger OCC",
	))
	return cmd
}

func (a *App) accessChangePINCmd() *cobra.Command {
	var global, application bool
	cmd := &cobra.Command{
		Use:   "change-pin",
		Short: "change a PIN, given the current one",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if global && application {
				return clierr.Usage("--global and --application name different PINs")
			}
			ctx := cmd.Context()
			var changedRef piv.Reference
			err := a.Session.OnCard(ctx, func(c *piv.Card) error {
				ref, err := resolvePIN(ctx, c, global, application)
				if err != nil {
					return err
				}
				if err := a.changeSecret(ctx, c, ref, "PIV_PIN", "PIV_NEW_PIN"); err != nil {
					return err
				}
				changedRef = ref
				return nil
			})
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(a.Out, "%s changed\n", changedRef.Name())
			return err
		},
	}
	bindPINChoiceFlags(cmd, &global, &application)
	return cmd
}

func (a *App) accessChangePUKCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "change-puk",
		Short: "change the PUK, given the current one: exactly 8 bytes",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			err := a.Session.OnCard(ctx, func(c *piv.Card) error {
				return a.changeSecret(ctx, c, piv.PUK, "PIV_PUK", "PIV_NEW_PUK")
			})
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(a.Out, "%s changed\n", piv.PUK.Name())
			return err
		},
	}
}

func (a *App) accessUnblockPINCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "unblock-pin",
		Short: "set a new application PIN with the PUK, unblocking it",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			err := a.Session.OnCard(ctx, func(c *piv.Card) error {
				puk, err := a.Session.Secret("PIV_PUK", piv.PUK.Name()+": ")
				if err != nil {
					return err
				}
				defer clear(puk)
				pin, err := a.Session.NewSecret("PIV_NEW_PIN", "new "+piv.ApplicationPIN.Name()+": ")
				if err != nil {
					return err
				}
				defer clear(pin)
				if err := c.UnblockPIN(ctx, puk, pin); err != nil {
					return session.ExplainPIN(piv.PUK, err)
				}
				return nil
			})
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(a.Out, "%s set and unblocked\n", piv.ApplicationPIN.Name())
			return err
		},
	}
}

func (a *App) accessCheckAdminKeyCmd() *cobra.Command {
	var oneWay bool
	var af *adminAlgFlags
	cmd := &cobra.Command{
		Use:   "check-admin-key",
		Short: "check the administration key: authenticate to the card, and the card to you",
		Long: "Mutual authentication, SP 800-73-5 part 2 Appendix A.2, unless --one-way asks for " +
			"A.1, which does not authenticate the card.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			key, err := a.Session.AdministrationKey()
			defer clear(key)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			var alg piv.Algorithm
			err = a.Session.OnCard(ctx, func(c *piv.Card) error {
				alg, err = session.Administer(ctx, c, key, af.algorithm(), oneWay)
				return err
			})
			if err != nil {
				return err
			}
			if oneWay {
				_, err = fmt.Fprintf(a.Out, "the card takes the administration key (%v); the card was not authenticated\n", alg)
				return err
			}
			_, err = fmt.Fprintln(a.Out, "the card takes the administration key, and proved it holds it")
			return err
		},
	}
	cmd.Flags().BoolVar(&oneWay, "one-way", false, "authenticate to the card only, as Appendix A.1 has it")
	af = bindAdminAlgFlags(cmd)
	return cmd
}

func bindPINChoiceFlags(cmd *cobra.Command, global, application *bool) {
	cmd.Flags().BoolVar(global, "global", false, "the Global PIN, rather than the one the card puts first")
	cmd.Flags().BoolVar(application, "application", false, "the application PIN, rather than the one the card puts first")
}

func resolvePIN(ctx context.Context, c *piv.Card, global, application bool) (piv.Reference, error) {
	switch {
	case global:
		return piv.GlobalPIN, nil
	case application:
		return piv.ApplicationPIN, nil
	default:
		return c.PrimaryPIN(ctx)
	}
}

func (a *App) changeSecret(ctx context.Context, c *piv.Card, ref piv.Reference, currentEnv, nextEnv string) error {
	current, err := a.Session.Secret(currentEnv, "current "+ref.Name()+": ")
	if err != nil {
		return err
	}
	defer clear(current)
	next, err := a.Session.NewSecret(nextEnv, "new "+ref.Name()+": ")
	if err != nil {
		return err
	}
	defer clear(next)
	if ref == piv.PUK {
		err = c.ChangePUK(ctx, current, next)
	} else {
		err = c.ChangePIN(ctx, ref, current, next)
	}
	if err != nil {
		return session.ExplainPIN(ref, err)
	}
	return nil
}
