package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
)

func keyPublicCommand() *cli.Command {
	return &cli.Command{
		Name:          "public",
		Usage:         "write the public key of the key in SLOT, from its certificate, as PEM",
		ArgsUsage:     "SLOT",
		Description:   slotHelp + " SP 800-73 has no command that reads a key's public key; its certificate holds it.",
		Arguments:     []cli.Argument{&cli.StringArg{Name: "slot"}},
		ShellComplete: completeArgs(slots),
		Flags:         []cli.Flag{outFlag()},
		Action:        keyPublic,
	}
}

func keyPublic(ctx context.Context, cmd *cli.Command) error {
	slot, err := slotArg(cmd)
	if err != nil {
		return err
	}
	var der []byte
	err = onCard(ctx, cmd, func(c *piv.Card) error {
		key, err := keyOf(ctx, c, slot, nil)
		if err != nil {
			return err
		}
		der, err = x509.MarshalPKIXPublicKey(key.Public())
		return err
	})
	if err != nil {
		return err
	}
	return output(cmd, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func keyVerifyCommand() *cli.Command {
	return &cli.Command{
		Name:          "verify",
		Usage:         "check SIGNATURE, of FILE, against the public key of SLOT's certificate, or --public's",
		ArgsUsage:     "SLOT FILE SIGNATURE",
		Description:   slotHelp + " --hash and --pss are as key sign took them. No PIN is needed.",
		Arguments:     []cli.Argument{&cli.StringArg{Name: "slot"}, &cli.StringArg{Name: "file"}, &cli.StringArg{Name: "signature"}},
		ShellComplete: completeArgs(signingSlots, files, files),
		Flags:         []cli.Flag{hashFlag(), &cli.BoolFlag{Name: "pss", Usage: "a signature of RSA PSS"}, publicFlag()},
		Action:        keyVerify,
	}
}

func keyVerify(ctx context.Context, cmd *cli.Command) error {
	h, ok := hashes[cmd.String("hash")]
	if !ok {
		return usage("--hash %q: one of %s", cmd.String("hash"), hashNames())
	}
	data, err := os.ReadFile(cmd.StringArg("file"))
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(cmd.StringArg("signature"))
	if err != nil {
		return err
	}
	public, err := publicArg(cmd)
	if err != nil {
		return err
	}
	if public == nil {
		slot, err := slotArg(cmd)
		if err != nil {
			return err
		}
		if err := onCard(ctx, cmd, func(c *piv.Card) error {
			key, err := keyOf(ctx, c, slot, nil)
			if err == nil {
				public = key.Public()
			}
			return err
		}); err != nil {
			return err
		}
	}
	hh := h.New()
	hh.Write(data)
	if err := verifySignature(public, h, hh.Sum(nil), sig, cmd.Bool("pss")); err != nil {
		return explained{msg: "the signature does not hold: " + err.Error(), err: piv.ErrSignature}
	}
	_, err = fmt.Fprintln(cmd.Root().Writer, "the signature holds")
	return err
}

func verifySignature(public crypto.PublicKey, h crypto.Hash, digest, sig []byte, pss bool) error {
	switch k := public.(type) {
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(k, digest, sig) {
			return errors.New("not by this ECC key")
		}
		return nil
	case *rsa.PublicKey:
		if pss {
			return rsa.VerifyPSS(k, h, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto})
		}
		return rsa.VerifyPKCS1v15(k, h, digest, sig)
	}
	return fmt.Errorf("a key of type %T", public)
}

// selfSigned is a certificate for key, signed by it, with subject, valid for
// days.
func selfSigned(ctx context.Context, key *piv.Key, subject *pkix.Name, days int, o piv.Option) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      *subject,
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.AddDate(0, 0, days),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key.Signer(ctx, o))
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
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
			alg, err := administrationAlgorithm(cmd, key)
			if err != nil {
				return err
			}
			if err := explainAdministration(c.AuthenticateAdministratorOneWay(ctx, alg, key)); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.Root().Writer, "the card takes the administration key (%v); the card was not authenticated\n", alg)
			return err
		}
		if err := administer(ctx, cmd, c, key); err != nil {
			return err
		}
		_, err := fmt.Fprintln(cmd.Root().Writer, "the card takes the administration key, and proved it holds it")
		return err
	})
}

// administrationAlgorithm is the algorithm --admin-algorithm names, or
// the one key's length says, AES-192 for 24 bytes.
func administrationAlgorithm(cmd *cli.Command, key []byte) (piv.Algorithm, error) {
	if name := adminAlgorithmName(cmd); name != "" {
		alg, ok := administrationAlgorithms[name]
		if !ok {
			return 0, usage("--admin-algorithm %q: one of %s", name, names(administrationAlgorithms))
		}
		return alg, nil
	}
	switch len(key) {
	case 16:
		return piv.AES128, nil
	case 24:
		return piv.AES192, nil
	case 32:
		return piv.AES256, nil
	}
	return 0, usage("a administration key of %d bytes: 16, 24 or 32", len(key))
}
