package main

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
)

// hashes are the hashes --hash names.
var hashes = map[string]crypto.Hash{
	"sha256":   crypto.SHA256,
	"sha384":   crypto.SHA384,
	"sha512":   crypto.SHA512,
	"sha3-256": crypto.SHA3_256,
	"sha3-384": crypto.SHA3_384,
	"sha3-512": crypto.SHA3_512,
}

// The flags several commands share. Each command gets flags of its own, made
// by these functions: urfave/cli keeps whether a flag was set in the flag
// itself, and a flag shared between commands, or between apps, would carry
// it from one run to the next.

func publicFlag() cli.Flag {
	return &cli.StringFlag{
		Name:  "public",
		Usage: "the key's public key or certificate, as PEM in `FILE`, for a slot without a certificate",
	}
}

func outFlag() cli.Flag {
	return &cli.StringFlag{
		Name:  "out",
		Usage: "write to `FILE` rather than to standard output",
	}
}

func hashFlag() cli.Flag {
	return &cli.StringFlag{
		Name:  "hash",
		Value: "sha256",
		Usage: "the `HASH`: " + names(hashes),
	}
}

const slotHelp = "SLOT is a key reference in hex: 9a PIV authentication, 9c digital signature, " +
	"9d key management, 9e card authentication, or 82 to 95, the retired key management keys."

// slotArg is the slot the SLOT argument names, by its key reference alone:
// one way to name a slot, the standard's. A name the package also reads,
// such as authentication, is answered with the reference to give instead.
func slotArg(cmd *cli.Command) (piv.Slot, error) {
	arg := cmd.StringArg("slot")
	if arg == "" {
		return 0, usage("give a SLOT, such as 9a; see %s --help", cmd.FullName())
	}
	var s piv.Slot
	if err := s.UnmarshalText([]byte(arg)); err != nil {
		return 0, usage("%q is not a slot: %s", arg, slotHelp)
	}
	if _, err := hex.DecodeString(arg); err != nil {
		return 0, usage("give %s as its key reference, %02x", arg, byte(s))
	}
	return s, nil
}

func keyCommand() *cli.Command {
	return &cli.Command{
		Name:    "keys",
		Aliases: []string{"key"},
		Usage:   "generate the private key in a slot, and use it",
		Description: slotHelp + " A PIN the key needs is asked for without echo, or read from PIV_PIN. " +
			"Generating a key needs the administration key, read in hex from PIV_ADMIN_KEY or asked for.",
		Commands: []*cli.Command{
			keyGenerateCommand(),
			keyPublicCommand(),
			{
				Name:      "sign",
				Usage:     "sign FILE, or standard input, with the key in SLOT",
				ArgsUsage: "SLOT [FILE]",
				Description: "The data is hashed with --hash, then signed: ECDSA as ASN.1 " +
					"DER, RSA as PKCS #1 v1.5 or, with --pss, PSS with a salt the hash's size.",
				Arguments:     []cli.Argument{&cli.StringArg{Name: "slot"}, &cli.StringArg{Name: "file"}},
				ShellComplete: completeArgs(signingSlots, files),
				Flags:         []cli.Flag{hashFlag(), &cli.BoolFlag{Name: "pss", Usage: "sign with RSA PSS"}, publicFlag(), outFlag()},
				Action:        keySign,
			},
			keyVerifyCommand(),
			keyEncryptCommand(),
			{
				Name:      "decrypt",
				Usage:     "decrypt FILE, or standard input, with the RSA key in SLOT",
				ArgsUsage: "SLOT [FILE]",
				Description: "The ciphertext is PKCS #1 v1.5 or, with --oaep, OAEP with " +
					"--hash for both the label and MGF1.",
				Arguments:     []cli.Argument{&cli.StringArg{Name: "slot"}, &cli.StringArg{Name: "file"}},
				ShellComplete: completeArgs(establishingSlots, files),
				Flags:         []cli.Flag{&cli.BoolFlag{Name: "oaep", Usage: "decrypt RSA OAEP"}, hashFlag(), publicFlag(), outFlag()},
				Action:        keyDecrypt,
			},
			{
				Name:      "ecdh",
				Usage:     "the shared secret of the ECC key in SLOT and PEER's public key",
				ArgsUsage: "SLOT PEER",
				Description: "PEER is a PEM public key or certificate. The shared secret, " +
					"the X coordinate of SP 800-56A's ECC CDH, is written in hex.",
				Arguments:     []cli.Argument{&cli.StringArg{Name: "slot"}, &cli.StringArg{Name: "peer"}},
				ShellComplete: completeArgs(establishingSlots, files),
				Flags:         []cli.Flag{publicFlag(), outFlag()},
				Action:        keyECDH,
			},
		},
	}
}

func keySign(ctx context.Context, cmd *cli.Command) error {
	if _, err := slotArg(cmd); err != nil {
		return err
	}
	h, ok := hashes[cmd.String("hash")]
	if !ok {
		return usage("--hash %q: one of %s", cmd.String("hash"), names(hashes))
	}
	data, err := input(cmd)
	if err != nil {
		return err
	}
	hh := h.New()
	hh.Write(data)
	digest := hh.Sum(nil)

	var opts crypto.SignerOpts = h
	if cmd.Bool("pss") {
		opts = &rsa.PSSOptions{Hash: h, SaltLength: rsa.PSSSaltLengthEqualsHash}
	}
	return useKey(ctx, cmd, true, func(k *piv.Key) ([]byte, error) {
		return k.Sign(ctx, digest, opts)
	})
}

func keyDecrypt(ctx context.Context, cmd *cli.Command) error {
	if _, err := slotArg(cmd); err != nil {
		return err
	}
	h, ok := hashes[cmd.String("hash")]
	if !ok {
		return usage("--hash %q: one of %s", cmd.String("hash"), names(hashes))
	}
	ciphertext, err := input(cmd)
	if err != nil {
		return err
	}
	var opts crypto.DecrypterOpts
	if cmd.Bool("oaep") {
		opts = &rsa.OAEPOptions{Hash: h}
	}
	return useKey(ctx, cmd, true, func(k *piv.Key) ([]byte, error) {
		return k.Decrypt(ctx, ciphertext, opts)
	})
}

func keyECDH(ctx context.Context, cmd *cli.Command) error {
	if _, err := slotArg(cmd); err != nil {
		return err
	}
	if cmd.StringArg("peer") == "" {
		return usage("give PEER, the other party's public key or certificate as PEM; see %s --help", cmd.FullName())
	}
	peer, err := readECDHPublicKey(cmd.StringArg("peer"))
	if err != nil {
		return err
	}
	return useKey(ctx, cmd, false, func(k *piv.Key) ([]byte, error) {
		z, err := k.ECDH(ctx, peer)
		if err != nil {
			return nil, err
		}
		defer clear(z)
		return []byte(hex.EncodeToString(z) + "\n"), nil
	})
}

// ecdhPublicKey is a public key crypto/ecdh can have, as an
// *ecdsa.PublicKey is.
type ecdhPublicKey interface {
	ECDH() (*ecdh.PublicKey, error)
}

// readECDHPublicKey reads a PEM public key, or certificate, of an ECC key, as
// crypto/ecdh has it.
func readECDHPublicKey(path string) (*ecdh.PublicKey, error) {
	public, err := readPublicKey(path)
	if err != nil {
		return nil, err
	}
	k, ok := public.(ecdhPublicKey)
	if !ok {
		return nil, usage("%s holds a %T, not an ECC key", path, public)
	}
	return k.ECDH()
}

// useKey runs fn with the key in the command's slot, asking for the PIN where
// the card wants it, and writes what fn returns to --out or standard output.
func useKey(ctx context.Context, cmd *cli.Command, binaryOut bool, fn func(*piv.Key) ([]byte, error)) error {
	slot, err := slotArg(cmd)
	if err != nil {
		return err
	}
	var public crypto.PublicKey
	if path := cmd.String("public"); path != "" {
		var err error
		if public, err = readPublicKey(path); err != nil {
			return err
		}
	}
	r, err := pickReader(ctx, cmd)
	if err != nil {
		return err
	}
	var prompt pinPrompt
	out, err := withCard(ctx, cmd, r, func(c *piv.Card) ([]byte, error) {
		key, err := keyOf(ctx, c, slot, public)
		if err != nil {
			return nil, err
		}
		c.SetPINPrompt(prompt.ask)
		return fn(key)
	})
	defer clear(out)
	if err != nil {
		return prompt.explain(err)
	}
	if binaryOut {
		return outputBinary(cmd, out)
	}
	return output(cmd, out)
}

// keyOf is the key in slot, its public key public where given, else the
// slot's certificate's.
func keyOf(ctx context.Context, c *piv.Card, slot piv.Slot, public crypto.PublicKey) (*piv.Key, error) {
	if public != nil {
		return c.KeyFor(slot, public)
	}
	key, err := c.Key(ctx, slot)
	if errors.Is(err, piv.ErrNotFound) {
		return nil, explained{msg: fmt.Sprintf("slot %v holds no certificate to take the key's public key from: give it with --public", slot), err: err}
	}
	if err != nil {
		return nil, fmt.Errorf("the public key of %v, from its certificate: %w; give it with --public", slot, err)
	}
	return key, nil
}

// readPublicKey reads a PEM public key (PUBLIC KEY) or certificate
// (CERTIFICATE) from path.
func readPublicKey(path string) (crypto.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	switch {
	case block == nil:
		return nil, fmt.Errorf("%s holds no PEM", path)
	case block.Type == "PUBLIC KEY":
		return x509.ParsePKIXPublicKey(block.Bytes)
	case block.Type == "CERTIFICATE":
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		return cert.PublicKey, nil
	}
	return nil, fmt.Errorf("%s holds a %s, not a PUBLIC KEY or CERTIFICATE", path, block.Type)
}

func keyPublicCommand() *cli.Command {
	return &cli.Command{
		Name:          "export",
		Usage:         "write the public key in SLOT, as PEM or DER, from the slot's certificate",
		ArgsUsage:     "SLOT",
		Description:   "SP 800-73 has no command that reads a key's public key; the slot's certificate holds it.",
		Arguments:     []cli.Argument{&cli.StringArg{Name: "slot"}},
		ShellComplete: completeArgs(slots),
		Flags:         []cli.Flag{derFlag(), outFlag()},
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
		key, err := c.Key(ctx, slot)
		if errors.Is(err, piv.ErrNotFound) {
			return explained{msg: fmt.Sprintf("slot %v holds no certificate, which is where its key's public key is kept", slot), err: err}
		}
		if err != nil {
			return err
		}
		der, err = x509.MarshalPKIXPublicKey(key.Public())
		return err
	})
	if err != nil {
		return err
	}
	return outputEncoded(cmd, "PUBLIC KEY", der)
}

func keyVerifyCommand() *cli.Command {
	return &cli.Command{
		Name:          "verify",
		Usage:         "check that SIGNATURE, of FILE, was made by the key in SLOT",
		ArgsUsage:     "SLOT FILE SIGNATURE",
		Description:   "The public key is the slot's certificate's, or --public's. --hash and --pss are as keys sign took them. No PIN is needed.",
		Arguments:     []cli.Argument{&cli.StringArg{Name: "slot"}, &cli.StringArg{Name: "file"}, &cli.StringArg{Name: "signature"}},
		ShellComplete: completeArgs(signingSlots, files, files),
		Flags:         []cli.Flag{hashFlag(), &cli.BoolFlag{Name: "pss", Usage: "a signature of RSA PSS"}, publicFlag()},
		Action:        keyVerify,
	}
}

// slotPublicKey is the public key of the key in the command's slot: --public's,
// where it is given, and else the slot's certificate's, read from the card.
func slotPublicKey(ctx context.Context, cmd *cli.Command) (crypto.PublicKey, error) {
	public, err := publicArg(cmd)
	if err != nil || public != nil {
		return public, err
	}
	slot, err := slotArg(cmd)
	if err != nil {
		return nil, err
	}
	err = onCard(ctx, cmd, func(c *piv.Card) error {
		key, err := keyOf(ctx, c, slot, nil)
		if err == nil {
			public = key.Public()
		}
		return err
	})
	return public, err
}

func keyEncryptCommand() *cli.Command {
	return &cli.Command{
		Name:      "encrypt",
		Usage:     "encrypt FILE, or standard input, to the RSA key in SLOT",
		ArgsUsage: "SLOT [FILE]",
		Description: "The public key is the slot's certificate's, or --public's; the card is not asked to do " +
			"anything, as encrypting needs no private key. The plaintext is padded as PKCS #1 v1.5 or, with " +
			"--oaep, OAEP with --hash for both the label and MGF1. SLOT is 9d, or 82 to 95.",
		Arguments:     []cli.Argument{&cli.StringArg{Name: "slot"}, &cli.StringArg{Name: "file"}},
		ShellComplete: completeArgs(establishingSlots, files),
		Flags:         []cli.Flag{&cli.BoolFlag{Name: "oaep", Usage: "encrypt with RSA OAEP"}, hashFlag(), publicFlag(), outFlag()},
		Action:        keyEncrypt,
	}
}

func keyEncrypt(ctx context.Context, cmd *cli.Command) error {
	slot, err := slotArg(cmd)
	if err != nil {
		return err
	}
	if !slot.KeyEstablishment() {
		return usage("the card decrypts only with 9d, or 82 to 95, not %v", slot)
	}
	h, ok := hashes[cmd.String("hash")]
	if !ok {
		return usage("--hash %q: one of %s", cmd.String("hash"), names(hashes))
	}
	plaintext, err := input(cmd)
	if err != nil {
		return err
	}
	public, err := slotPublicKey(ctx, cmd)
	if err != nil {
		return err
	}
	pub, ok := public.(*rsa.PublicKey)
	if !ok {
		return usage("the key in %v is %s, not RSA: an ECC key agrees a secret, with keys ecdh", slot, publicKeyName(public))
	}
	var ciphertext []byte
	if cmd.Bool("oaep") {
		ciphertext, err = rsa.EncryptOAEP(h.New(), rand.Reader, pub, plaintext, nil)
	} else {
		//nolint:staticcheck // SP 800-73-5 part 2 Appendix A.5.1: what the card decrypts, decrypt included
		ciphertext, err = rsa.EncryptPKCS1v15(rand.Reader, pub, plaintext)
	}
	if err != nil {
		return err
	}
	return outputBinary(cmd, ciphertext)
}

func keyVerify(ctx context.Context, cmd *cli.Command) error {
	h, ok := hashes[cmd.String("hash")]
	if !ok {
		return usage("--hash %q: one of %s", cmd.String("hash"), names(hashes))
	}
	data, err := os.ReadFile(cmd.StringArg("file"))
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(cmd.StringArg("signature"))
	if err != nil {
		return err
	}
	public, err := slotPublicKey(ctx, cmd)
	if err != nil {
		return err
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

func keyGenerateCommand() *cli.Command {
	return &cli.Command{
		Name:      "generate",
		Usage:     "generate a new key pair in SLOT, and write its public key as PEM",
		ArgsUsage: "SLOT",
		Description: "The key replaces the slot's; its certificate is left as it was, unless --selfsign, with --subject, " +
			"puts one for the new key there.",
		Arguments:     []cli.Argument{&cli.StringArg{Name: "slot"}},
		ShellComplete: completeArgs(generationSlots),
		Flags: append([]cli.Flag{
			&cli.StringFlag{Name: "algorithm", Value: "eccp256", Usage: "the key's `ALGORITHM`: " + names(keyAlgorithms)},
			&cli.BoolFlag{Name: "selfsign", Usage: "put a certificate for the new key in the slot, signed by it, for --subject"},
			subjectFlag(false),
			&cli.IntFlag{Name: "days", Value: 365, Usage: "how many `DAYS` the --selfsign certificate is valid for"},
			compressFlag(), outFlag(), forceFlag(),
		}, administrationFlags()...),
		Action: keyGenerate,
	}
}

func keyGenerate(ctx context.Context, cmd *cli.Command) error {
	slot, err := slotArg(cmd)
	if err != nil {
		return err
	}
	alg, ok := keyAlgorithms[cmd.String("algorithm")]
	if !ok {
		return usage("--algorithm %q: one of %s", cmd.String("algorithm"), names(keyAlgorithms))
	}
	selfsign := cmd.Bool("selfsign")
	switch {
	case !selfsign && cmd.Bool("compress"):
		return usage("--compress compresses the --selfsign certificate: give --selfsign too")
	case !selfsign && cmd.String("subject") != "":
		return usage("--subject is the --selfsign certificate's: give --selfsign too")
	case selfsign && cmd.String("subject") == "":
		return usage("--selfsign needs --subject, such as --subject \"CN=A. Person\"")
	}
	var subject *pkix.Name
	if selfsign {
		n, err := parseName(cmd.String("subject"))
		if err != nil {
			return err
		}
		if slot == piv.SlotKeyManagement {
			return usage("--selfsign: the key management key does not sign, SP 800-73-5 part 2 §3.2.4; request its certificate from a CA")
		}
		subject = &n
	}
	var der []byte
	var prompt pinPrompt
	var cert *x509.Certificate
	err = administered(ctx, cmd, func(c *piv.Card) error {
		if err := confirmReplace(ctx, cmd, c, slot, "replace its key, which cannot be undone"); err != nil {
			return err
		}
		key, err := c.GenerateKey(ctx, slot, alg)
		if err != nil {
			return err
		}
		if der, err = x509.MarshalPKIXPublicKey(key.Public()); err != nil {
			return err
		}
		if subject == nil {
			return nil
		}
		c.SetPINPrompt(prompt.ask)
		if cert, err = selfSigned(ctx, key, subject, cmd.Int("days")); err != nil {
			return prompt.explain(err)
		}
		return putCertificate(ctx, cmd, c, slot, cert)
	})
	if err != nil {
		return err
	}
	if cert != nil {
		_, _ = fmt.Fprintf(cmd.Root().ErrWriter, "%v: %s, until %s\n", slot, cert.Subject, cert.NotAfter.Format(time.DateOnly))
	}
	return output(cmd, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// keyAlgorithms are what key generate's --algorithm names.
var keyAlgorithms = map[string]piv.Algorithm{
	"rsa1024": piv.RSA1024,
	"rsa2048": piv.RSA2048,
	"rsa3072": piv.RSA3072,
	"eccp256": piv.ECCP256,
	"eccp384": piv.ECCP384,
}
