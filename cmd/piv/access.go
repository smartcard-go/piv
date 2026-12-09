package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/biometric"
)

func accessCommand() *cli.Command {
	finger := &cli.StringFlag{Name: "finger", Value: "primary", Usage: "the `FINGER`: primary or secondary"}
	return &cli.Command{
		Name:  "access",
		Usage: "PINs, PUK, fingers and the administration key",
		Description: "A PIN is asked for without echo, or read from PIV_PIN; a new one from PIV_NEW_PIN, the PUK " +
			"from PIV_PUK and PIV_NEW_PUK, and the administration key, in hex, from PIV_ADMIN_KEY. Where the card " +
			"has a Global PIN too, the commands are about the PIN it asks for first, unless --global or " +
			"--application names one.",
		Commands: []*cli.Command{
			{
				Name:   "status",
				Usage:  "show each PIN and finger: the tries left, and whether it is verified",
				Action: accessStatus,
			},
			{Name: "verify-pin", Usage: "present a PIN to the card", Flags: pinFlags(), Action: pinVerify},
			{
				Name:      "verify-finger",
				Usage:     "present a finger's minutiae, from FILE or - for standard input",
				ArgsUsage: "FILE",
				Description: "The minutiae are 3 bytes each, in ISO/IEC 19794-2's compact card format. A verified " +
					"finger stands in for the PIN where the card allows it. Over a contactless interface the card " +
					"takes them under secure messaging alone: add --secure.",
				Flags:     []cli.Flag{finger},
				Arguments: []cli.Argument{&cli.StringArg{Name: "file"}},
				Action:    occVerify,
			},
			{Name: "change-pin", Usage: "change a PIN, given the current one", Flags: pinFlags(), Action: pinChange},
			{
				Name:   "change-puk",
				Usage:  "change the PUK, given the current one: exactly 8 bytes",
				Action: pukChange,
			},
			{
				Name:   "unblock-pin",
				Usage:  "set a new application PIN with the PUK, unblocking it",
				Action: pinUnblock,
			},
			{
				Name:        "forget-pin",
				Usage:       "have the card forget that a PIN was verified, so that it asks for it again",
				Description: "The PIN's tries left are left as they are.",
				Flags:       pinFlags(),
				Action:      pinForget,
			},
			{
				Name:  "check-admin-key",
				Usage: "check the administration key: authenticate to the card, and the card to you",
				Description: "Mutual authentication, SP 800-73-5 part 2 Appendix A.2, unless --one-way asks for " +
					"A.1, which does not authenticate the card.",
				Flags: append([]cli.Flag{
					&cli.BoolFlag{Name: "one-way", Usage: "authenticate to the card only, as Appendix A.1 has it"},
				}, administrationFlags()...),
				Action: adminAuthenticate,
			},
		},
	}
}

// pinFlags() choose the PIN a command is about, where the card has two.
func pinFlags() []cli.Flag {
	return []cli.Flag{
		&cli.BoolFlag{Name: "global", Usage: "the Global PIN, rather than the one the card puts first"},
		&cli.BoolFlag{Name: "application", Usage: "the application PIN, rather than the one the card puts first"},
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
			return say("wrong %v, which is now blocked: set a new one with piv access unblock-pin", ref)
		}
		if r.Blocked {
			return say("wrong %v, which is now blocked", ref)
		}
		return say("wrong %v: %d tries left", ref, r.Retries)
	case errors.Is(err, piv.ErrBlocked) && ref == piv.ApplicationPIN:
		return say("the %v is blocked: set a new one with piv access unblock-pin", ref)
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

// fingerStatuses are the fingers the card compares, which its BIT Group
// Template lists: none where it has none.
func fingerStatuses(ctx context.Context, c *piv.Card) ([]occJSON, error) {
	group, err := c.Get[piv.BiometricGroup](ctx)
	if errors.Is(err, piv.ErrNotFound) {
		return []occJSON{}, nil
	}
	if err != nil {
		return nil, err
	}
	fingers := make([]occJSON, 0, len(group.BITs))
	for _, value := range group.BITs {
		bit, err := biometric.ParseBIT(value)
		if err != nil {
			return nil, fmt.Errorf("a BIT: %w", err)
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

// accessJSON is what guards the card: its PINs, and the fingers it compares.
type accessJSON struct {
	PINs    []pinJSON `json:"pins"`
	Fingers []occJSON `json:"fingers"`
}

func accessOf(ctx context.Context, c *piv.Card) (accessJSON, error) {
	pins, err := pinStatuses(ctx, c)
	if err != nil {
		return accessJSON{}, err
	}
	fingers, err := fingerStatuses(ctx, c)
	if err != nil {
		return accessJSON{}, err
	}
	return accessJSON{PINs: pins, Fingers: fingers}, nil
}

// rows writes a row for each PIN and finger, under a header.
func (a *accessJSON) rows(s *sheet) {
	rows := make([][3]string, 0, len(a.PINs)+len(a.Fingers))
	details := false
	for _, p := range a.PINs {
		note := ""
		if p.Primary && len(a.PINs) > 1 {
			note = "asked for first"
		}
		rows = append(rows, [3]string{p.Name, tries(p.Verified, p.Blocked, p.Retries), note})
	}
	for _, f := range a.Fingers {
		var note []string
		if f.Finger != 0 { // 0: the card does not say which
			note = append(note, fingerName(f.Finger))
		}
		if f.Most > 0 {
			note = append(note, fmt.Sprintf("%d to %d minutiae", f.Least, f.Most))
		}
		rows = append(rows, [3]string{f.Name, tries(f.Verified, f.Blocked, f.Retries), strings.Join(note, ", ")})
	}
	for _, r := range rows {
		details = details || r[2] != ""
	}
	if details { // a column no row fills goes unnamed
		s.header("name", "status", "details")
	} else {
		s.header("name", "status")
	}
	for _, r := range rows {
		s.row(r[:]...)
	}
}

func accessStatus(ctx context.Context, cmd *cli.Command) error {
	return onCard(ctx, cmd, func(c *piv.Card) error {
		a, err := accessOf(ctx, c)
		if err != nil {
			return err
		}
		return report(cmd, &a, func(w io.Writer) error {
			s := newSheet(w)
			a.rows(s)
			return s.flush()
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
		_, err := fmt.Fprintf(cmd.Root().Writer, "%v verified\n", ref)
		return err
	})
}
