package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
)

// secureFlags() are the global flags of secure messaging and the virtual
// contact interface.
func secureFlags() []cli.Flag {
	return []cli.Flag{
		&cli.BoolFlag{
			Name:     "secure",
			Aliases:  []string{"s"},
			Category: categoryCard,
			Usage:    "speak to the card under secure messaging: encrypted and MACed, SP 800-73-5 part 2 §4",
			Sources:  cli.EnvVars("PIV_SECURE"),
		},
		&cli.BoolFlag{
			Name:     "pair",
			Category: categoryCard,
			Usage:    "contactless: secure messaging and the pairing code (PIV_PAIRING_CODE), to use the PIN and keys",
		},
		&cli.BoolFlag{
			Name:     "extended",
			Category: categoryCard,
			Usage:    "send long commands as extended APDUs, where the card and reader take them",
			Sources:  cli.EnvVars("PIV_EXTENDED"),
		},
	}
}

// secure is c under secure messaging, where --secure or --pair asks, and with
// the pairing code verified, where --pair does.
func secure(ctx context.Context, cmd *cli.Command, c *piv.Card) (*piv.Card, error) {
	root := cmd.Root()
	if !root.Bool("secure") && !root.Bool("pair") {
		return c, nil
	}
	s, err := c.SecureMessaging(ctx, &piv.SecureMessagingOptions{SignerTrusted: true})
	if err != nil {
		return nil, explained{msg: "secure messaging: " + strings.TrimPrefix(explain(err), "piv: secure messaging: "), err: err}
	}
	if root.Bool("trace") {
		_, _ = fmt.Fprintf(root.ErrWriter, "# secure messaging with %v, cipher suite %s: what follows is encrypted\n",
			s.CardUUID(), suiteName(s.CVC.Suite()))
	}
	if root.Bool("pair") {
		code, err := secret("PIV_PAIRING_CODE", "pairing code: ")
		defer clear(code)
		if err != nil {
			return nil, err
		}
		if err := s.VerifyPIN(ctx, piv.PairingCodeReference, code); err != nil {
			msg := "the pairing code: " + explain(err)
			if errors.Is(err, piv.ErrAuthenticationFailed) {
				msg = "the pairing code is wrong: the virtual contact interface stays closed"
			}
			return nil, explained{msg: msg, err: err}
		}
	}
	return s.Card, nil
}

func suiteName(a piv.Algorithm) string {
	if a == piv.CipherSuite7 {
		return "7 (P-384, AES-256)"
	}
	return "2 (P-256, AES-128)"
}
