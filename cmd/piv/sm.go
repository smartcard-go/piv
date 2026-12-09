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
			Name:    "secure",
			Aliases: []string{"s"},
			Usage: "speak to the card under secure messaging, SP 800-73-5 part 2 §4: encrypted and MACed, its CVC " +
				"checked against the signer the card holds (piv card authenticate --sm checks that signer too)",
			Sources: cli.EnvVars("PIV_SECURE"),
		},
		&cli.BoolFlag{
			Name: "pair",
			Usage: "open the virtual contact interface: secure messaging, then the pairing code, read from " +
				"PIV_PAIRING_CODE or asked for; over it, a contactless card takes the PIN and the keys",
		},
		&cli.BoolFlag{
			Name:    "extended",
			Usage:   "send long commands as extended APDUs, not chained, for a card and reader that take them",
			Sources: cli.EnvVars("PIV_EXTENDED"),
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
