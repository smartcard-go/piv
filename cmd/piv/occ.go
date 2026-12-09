package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/biometric"
)

func occCommand() *cli.Command {
	finger := &cli.StringFlag{Name: "finger", Value: "primary", Usage: "the `FINGER`: primary (96) or secondary (97)"}
	return &cli.Command{
		Name:  "occ",
		Usage: "on-card comparison: the cardholder verified by a finger the card compares, SP 800-76-2 §5",
		Commands: []*cli.Command{{
			Name:   "status",
			Usage:  "show the fingers the card compares, the minutiae each takes, and the tries left",
			Action: occStatus,
		}, {
			Name:      "verify",
			Usage:     "present a finger's minutiae: 3 bytes each, ISO/IEC 19794-2's compact card format, from FILE or - for standard input",
			ArgsUsage: "FILE",
			Description: "Over a contactless interface the card takes them under secure messaging alone: add --secure. " +
				"A verified finger stands in for the PIN where the card says \"PIN or OCC\".",
			Flags:     []cli.Flag{finger},
			Arguments: []cli.Argument{&cli.StringArg{Name: "file"}},
			Action:    occVerify,
		}},
	}
}

type occJSON struct {
	Reference string `json:"reference"`
	Name      string `json:"name"`
	Finger    byte   `json:"finger"`
	Least     int    `json:"least_minutiae,omitempty"`
	Most      int    `json:"most_minutiae,omitempty"`
	Verified  bool   `json:"verified"`
	Blocked   bool   `json:"blocked"`
	Retries   *int   `json:"retries,omitempty"`
}

func occStatus(ctx context.Context, cmd *cli.Command) error {
	return onCard(ctx, cmd, func(c *piv.Card) error {
		group, err := c.Get[piv.BiometricGroup](ctx)
		if errors.Is(err, piv.ErrNotFound) {
			return explained{msg: "the card does no on-card comparison: it has no BIT Group Template", err: err}
		}
		if err != nil {
			return err
		}
		var fingers []occJSON
		for _, value := range group.BITs {
			bit, err := biometric.ParseBIT(value)
			if err != nil {
				return fmt.Errorf("a BIT: %w", err)
			}
			ref := piv.Reference(bit.Reference)
			f := occJSON{
				Reference: fmt.Sprintf("%02X", bit.Reference),
				Name:      nameWithoutCode(ref),
				Finger:    bit.Header.Subtype,
			}
			if p := bit.Header.Parameters; p != nil {
				f.Least, f.Most = int(p.Minutiae[0]), int(p.Minutiae[1])
			}
			st, err := c.VerificationStatus(ctx, ref)
			if err != nil {
				return err
			}
			f.Verified, f.Blocked = st.Verified, st.Blocked
			if !st.Verified {
				f.Retries = &st.Retries
			}
			fingers = append(fingers, f)
		}
		return report(cmd, fingers, func(w io.Writer) error {
			tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
			for _, f := range fingers {
				status := "verified"
				switch {
				case f.Blocked:
					status = "blocked"
				case !f.Verified:
					status = fmt.Sprintf("%d tries left", *f.Retries)
				}
				_, _ = fmt.Fprintf(tw, "%s (%s)\t%s\t%s, %d to %d minutiae\n", f.Name, f.Reference, status, fingerName(f.Finger), f.Least, f.Most)
			}
			return tw.Flush()
		})
	})
}

// fingerName is a finger position, SP 800-76-2 table 8 column B.
func fingerName(subtype byte) string {
	side := map[byte]string{0x01: "right", 0x02: "left"}[subtype&0x03]
	finger := map[byte]string{0x04: "thumb", 0x08: "index finger", 0x0C: "middle finger", 0x10: "ring finger", 0x14: "little finger"}[subtype&0x1C]
	if side == "" || finger == "" {
		return fmt.Sprintf("finger %02X", subtype)
	}
	return side + " " + finger
}

func occVerify(ctx context.Context, cmd *cli.Command) error {
	ref, ok := map[string]piv.Reference{"primary": piv.PrimaryFingerOCC, "secondary": piv.SecondaryFingerOCC}[cmd.String("finger")]
	if !ok {
		return usage("--finger %q: primary or secondary", cmd.String("finger"))
	}
	if cmd.StringArg("file") == "" {
		return usage("the minutiae: a FILE, or - for standard input")
	}
	minutiae, err := input(cmd)
	if err != nil {
		return err
	}
	return onCard(ctx, cmd, func(c *piv.Card) error {
		if err := c.VerifyFinger(ctx, ref, minutiae); err != nil {
			if r, _ := piv.VerificationStatusOf(err); errors.Is(err, piv.ErrVerificationFailed) {
				return explained{msg: fmt.Sprintf("the finger does not match: %d tries left", r.Retries), err: err}
			}
			return err
		}
		_, err := fmt.Fprintf(cmd.Root().Writer, "%v: verified\n", ref)
		return err
	})
}
