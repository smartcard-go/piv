package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
)

func adminCommand() *cli.Command {
	return &cli.Command{
		Name:  "admin",
		Usage: "the card's administrator, who holds the administration key",
		Commands: []*cli.Command{{
			Name:  "authenticate",
			Usage: "check the administration key: authenticate to the card, and the card to you",
			Description: "Mutual authentication, SP 800-73-5 part 2 Appendix A.2, unless --one-way asks for A.1, " +
				"which does not authenticate the card. The key is read, in hex, from PIV_ADMIN_KEY or asked for.",
			Flags: append([]cli.Flag{
				&cli.BoolFlag{Name: "one-way", Usage: "authenticate to the card only, as Appendix A.1 has it"},
			}, administrationFlags()...),
			Action: adminAuthenticate,
		}},
	}
}

func adminAuthenticate(ctx context.Context, cmd *cli.Command) error {
	key, err := administrationKey()
	defer clear(key)
	if err != nil {
		return err
	}
	return onCard(ctx, cmd, func(c *piv.Card) error {
		if cmd.Bool("one-way") {
			alg, err := administer(ctx, cmd, c, key, true)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.Root().Writer, "the card takes the administration key (%v); the card was not authenticated\n", alg)
			return err
		}
		if _, err := administer(ctx, cmd, c, key, false); err != nil {
			return err
		}
		_, err := fmt.Fprintln(cmd.Root().Writer, "the card takes the administration key, and proved it holds it")
		return err
	})
}

func administrationFlags() []cli.Flag {
	return []cli.Flag{
		&cli.StringFlag{
			Name: "admin-algorithm",
			Usage: "the administration key's `ALGORITHM`: " + names(administrationAlgorithms) +
				"; by default, the one its length says, AES-192 then 3DES for 24 bytes",
		},
		// The name other tools give it, taken still.
		&cli.StringFlag{Name: "management-algorithm", Hidden: true},
	}
}

// administrationAlgorithms are what --admin-algorithm names.
var administrationAlgorithms = map[string]piv.Algorithm{
	"3des":   piv.TripleDES,
	"aes128": piv.AES128,
	"aes192": piv.AES192,
	"aes256": piv.AES256,
}

func names[V any](m map[string]V) string {
	return strings.Join(slices.Sorted(maps.Keys(m)), ", ")
}

// adminAlgorithmName is the algorithm --admin-algorithm names, or its older
// name, --management-algorithm.
func adminAlgorithmName(cmd *cli.Command) string {
	if name := cmd.String("admin-algorithm"); name != "" {
		return name
	}
	return cmd.String("management-algorithm")
}

// adminKeyEnv is where the administration key is read from: PIV_ADMIN_KEY,
// or PIV_MANAGEMENT_KEY, the name other tools give it.
func adminKeyEnv() string {
	if _, ok := os.LookupEnv("PIV_ADMIN_KEY"); !ok {
		if _, ok := os.LookupEnv("PIV_MANAGEMENT_KEY"); ok {
			return "PIV_MANAGEMENT_KEY"
		}
	}
	return "PIV_ADMIN_KEY"
}

// administrationKey reads the administration key, in hex, from
// PIV_ADMIN_KEY or the terminal. The caller clears it.
func administrationKey() ([]byte, error) {
	text, err := secret(adminKeyEnv(), "administration key (hex): ")
	defer clear(text)
	if err != nil {
		return nil, err
	}
	key := make([]byte, hex.DecodedLen(len(text)))
	if _, err := hex.Decode(key, text); err != nil {
		clear(key)
		return nil, fmt.Errorf("the administration key is not hex: %w", err)
	}
	return key, nil
}

// adminAlgorithms are the algorithms to try the administration key with:
// the one --admin-algorithm names, or those key's length allows, AES-192
// before 3DES for 24 bytes.
func adminAlgorithms(cmd *cli.Command, key []byte) ([]piv.Algorithm, error) {
	if name := adminAlgorithmName(cmd); name != "" {
		alg, ok := administrationAlgorithms[name]
		if !ok {
			return nil, usage("--admin-algorithm %q: one of %s", name, names(administrationAlgorithms))
		}
		return []piv.Algorithm{alg}, nil
	}
	switch len(key) {
	case 16:
		return []piv.Algorithm{piv.AES128}, nil
	case 24:
		return []piv.Algorithm{piv.AES192, piv.TripleDES}, nil
	case 32:
		return []piv.Algorithm{piv.AES256}, nil
	}
	return nil, usage("an administration key of %d bytes: 16, 24 or 32", len(key))
}

// administer authenticates the administrator with key, mutually or, with
// oneWay, as Appendix A.1 has it, and returns the algorithm the card took it
// as: the first of adminAlgorithms the card does not refuse as another than
// its own.
func administer(ctx context.Context, cmd *cli.Command, c *piv.Card, key []byte, oneWay bool) (piv.Algorithm, error) {
	algs, err := adminAlgorithms(cmd, key)
	if err != nil {
		return 0, err
	}
	authenticate := c.AuthenticateAdministrator
	if oneWay {
		authenticate = c.AuthenticateAdministratorOneWay
	}
	for _, alg := range algs {
		// Another algorithm than the card's is refused at the first exchange,
		// before any key is tried: with 6A86, as SP 800-73-5 §3.2.4 has it, or
		// 6A80, as some cards answer. A wrong key fails later, with 6982.
		err = authenticate(ctx, alg, key)
		if !errors.Is(err, piv.ErrIncorrectP1P2) && !errors.Is(err, piv.ErrIncorrectData) {
			return alg, explainAdministration(err)
		}
	}
	return 0, explainAdministration(err)
}

func explainAdministration(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, piv.ErrSecurityNotSatisfied):
		return explained{msg: "the card does not take that administration key", err: errors.Join(errWrongSecret, err)}
	case errors.Is(err, piv.ErrIncorrectP1P2), errors.Is(err, piv.ErrIncorrectData):
		return fmt.Errorf("the card refuses the administration key's algorithm, or its exchange: set --admin-algorithm (%w)", err)
	}
	return err
}

// administered runs fn on the card the command picks, its administrator
// authenticated with the key it reads first.
func administered(ctx context.Context, cmd *cli.Command, fn func(*piv.Card) error) error {
	key, err := administrationKey()
	defer clear(key)
	if err != nil {
		return err
	}
	return onCard(ctx, cmd, func(c *piv.Card) error {
		if _, err := administer(ctx, cmd, c, key, false); err != nil {
			return err
		}
		return fn(c)
	})
}
