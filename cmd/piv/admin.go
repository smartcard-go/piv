package main

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"
	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
)

// administrationAlgorithms are what --admin-algorithm names.
var administrationAlgorithms = map[string]piv.Algorithm{
	"3des":   piv.TripleDES,
	"aes128": piv.AES128,
	"aes192": piv.AES192,
	"aes256": piv.AES256,
}

// keyAlgorithms are what key generate's --algorithm names.
var keyAlgorithms = map[string]piv.Algorithm{
	"rsa1024": piv.RSA1024,
	"rsa2048": piv.RSA2048,
	"rsa3072": piv.RSA3072,
	"eccp256": piv.ECCP256,
	"eccp384": piv.ECCP384,
}

func names[V any](m map[string]V) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return strings.Join(keys, ", ")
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
	case errors.Is(err, iso7816.ErrSecurityNotSatisfied):
		return explained{msg: "the card does not take that administration key", err: errors.Join(errWrongSecret, err)}
	case errors.Is(err, iso7816.ErrIncorrectP1P2), errors.Is(err, iso7816.ErrIncorrectData):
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

// slotArg is the slot the SLOT argument names.
func slotArg(cmd *cli.Command) (piv.Slot, error) {
	var s piv.Slot
	if err := s.UnmarshalText([]byte(cmd.StringArg("slot"))); err != nil {
		return 0, explained{msg: strings.TrimPrefix(err.Error(), "piv: "), err: errUsage}
	}
	return s, nil
}

func certPut(ctx context.Context, cmd *cli.Command) error {
	slot, err := slotArg(cmd)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(cmd.StringArg("file"))
	if err != nil {
		return err
	}
	if block, _ := pem.Decode(b); block != nil && block.Type == "CERTIFICATE" {
		b = block.Bytes
	}
	cert, err := x509.ParseCertificate(b)
	if err != nil {
		return err
	}
	return administered(ctx, cmd, func(c *piv.Card) error {
		if err := confirmReplace(ctx, cmd, c, slot, "replace it"); err != nil {
			return err
		}
		put := c.PutCertificate
		if cmd.Bool("compress") {
			put = c.PutCompressedCertificate
		}
		if err := put(ctx, slot, cert); err != nil {
			return err
		}
		_, err := fmt.Fprintf(cmd.Root().Writer, "%v: %s\n", slot, cert.Subject)
		return err
	})
}

func certDelete(ctx context.Context, cmd *cli.Command) error {
	slot, err := slotArg(cmd)
	if err != nil {
		return err
	}
	return administered(ctx, cmd, func(c *piv.Card) error {
		cert, err := c.Certificate(ctx, slot)
		if err != nil {
			return err // an empty slot has nothing to delete
		}
		if err := confirm(cmd, fmt.Sprintf("delete the certificate for %s in slot %v?", cert.Subject, slot)); err != nil {
			return err
		}
		return c.DeleteCertificate(ctx, slot)
	})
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
	var subject *pkix.Name
	if s := cmd.String("selfsign"); s != "" {
		n, err := parseName(s)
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
		return c.PutCertificate(ctx, slot, cert)
	})
	if err != nil {
		return err
	}
	if cert != nil {
		_, _ = fmt.Fprintf(cmd.Root().ErrWriter, "%v: %s, until %s\n", slot, cert.Subject, cert.NotAfter.Format(time.DateOnly))
	}
	return output(cmd, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func keyGenerateCommand() *cli.Command {
	return &cli.Command{
		Name:      "generate",
		Usage:     "generate a key pair in SLOT, 9A, 9C, 9D or 9E, and write its public key as PEM",
		ArgsUsage: "SLOT",
		Description: "The key replaces the slot's; its certificate is left as it was. The card's " +
			"administration key is read, in hex, from PIV_ADMIN_KEY or asked for without echo.",
		Arguments:     []cli.Argument{&cli.StringArg{Name: "slot"}},
		ShellComplete: completeArgs(generationSlots),
		Flags: append([]cli.Flag{
			&cli.StringFlag{Name: "algorithm", Value: "eccp256", Usage: "the key's `ALGORITHM`: " + names(keyAlgorithms)},
			&cli.StringFlag{Name: "selfsign", Usage: "put a certificate for the new key in the slot, signed by it, for the subject `NAME`, such as CN=A. Person"},
			&cli.IntFlag{Name: "days", Value: 365, Usage: "how many `DAYS` the --selfsign certificate is valid for"},
			outFlag(), forceFlag(),
		}, administrationFlags()...),
		Action: keyGenerate,
	}
}

// objects are SP 800-73-5 part 1 table 3's data objects, by the names the
// command takes; a certificate object is named by its tag in hex.
var objects = map[string]tlv.Tag{
	"capability":          piv.ObjectCapability,
	"chuid":               piv.ObjectCHUID,
	"fingerprints":        piv.ObjectFingerprints,
	"security-object":     piv.ObjectSecurityObject,
	"facial-image":        piv.ObjectFacialImage,
	"printed-information": piv.ObjectPrintedInformation,
	"discovery":           piv.ObjectDiscovery,
	"key-history":         piv.ObjectKeyHistory,
	"iris-images":         piv.ObjectIrisImages,
	"biometric-group":     piv.ObjectBiometricGroup,
	"sm-signer":           piv.ObjectSecureMessagingSigner,
	"pairing-code":        piv.ObjectPairingCode,
}

// objectArg is the object the OBJECT argument names, or gives in hex.
func objectArg(cmd *cli.Command) (tlv.Tag, error) {
	name := strings.ToLower(cmd.StringArg("object"))
	if t, ok := objects[name]; ok {
		return t, nil
	}
	if n, err := strconv.ParseUint(strings.TrimPrefix(name, "0x"), 16, 32); err == nil && n > 0 {
		return tlv.Tag(n), nil
	}
	return 0, usage("%q is not an object: a tag in hex, or one of %s", cmd.StringArg("object"), names(objects))
}

func objectCommand() *cli.Command {
	desc := "OBJECT is a tag in hex, such as 5fc102, or one of " + names(objects) + ". " +
		"A value is the object's, without the 53 (or 7E, 7F61) it is wrapped in."
	return &cli.Command{
		Name:        "object",
		Usage:       "the card's data objects: list, show, edit, get and put",
		Description: desc,
		Commands: []*cli.Command{
			{
				Name:   "list",
				Usage:  "list the objects the card holds, and their sizes",
				Action: objectList,
			},
			{
				Name:      "show",
				Usage:     "show OBJECT decoded, as JSON",
				ArgsUsage: "OBJECT",
				Description: "OBJECT is one of " + names(typedObjects) + ". One the PIN guards asks for " +
					"it, or reads PIV_PIN.",
				Arguments:     []cli.Argument{&cli.StringArg{Name: "object"}},
				ShellComplete: completeArgs(shownObjects),
				Action:        objectShow,
			},
			objectEditCommand(),
			{
				Name:          "get",
				Usage:         "write OBJECT's value",
				ArgsUsage:     "OBJECT",
				Arguments:     []cli.Argument{&cli.StringArg{Name: "object"}},
				ShellComplete: completeArgs(objectNames),
				Flags:         []cli.Flag{outFlag()},
				Action:        objectGet,
			},
			{
				Name:          "put",
				Usage:         "replace OBJECT's value with FILE's, or standard input's",
				ArgsUsage:     "OBJECT [FILE]",
				Description:   desc + " The card's administration key is read, in hex, from PIV_ADMIN_KEY or asked for.",
				Arguments:     []cli.Argument{&cli.StringArg{Name: "object"}, &cli.StringArg{Name: "file"}},
				ShellComplete: completeArgs(objectNames, files),
				Flags: append([]cli.Flag{
					&cli.StringFlag{Name: "from-json", Usage: "write the object as `FILE`'s JSON has it, as show writes it"},
					forceFlag(),
				}, administrationFlags()...),
				Action: objectPut,
			},
		},
	}
}

func objectGet(ctx context.Context, cmd *cli.Command) error {
	object, err := objectArg(cmd)
	if err != nil {
		return err
	}
	var value []byte
	var prompt pinPrompt
	if err := onCard(ctx, cmd, func(c *piv.Card) error {
		var err error
		value, err = c.Object(ctx, object)
		if errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
			// The PIN guards it: ask, verify, and read it again, as show does.
			if err = verifyPrimary(ctx, c, &prompt); err == nil {
				value, err = c.Object(ctx, object)
			}
		}
		if err != nil {
			return prompt.explain(err)
		}
		return nil
	}); err != nil {
		return err
	}
	return outputBinary(cmd, value)
}

func objectPut(ctx context.Context, cmd *cli.Command) error {
	if cmd.String("from-json") != "" {
		return objectPutJSON(ctx, cmd)
	}
	object, err := objectArg(cmd)
	if err != nil {
		return err
	}
	value, err := input(cmd)
	if err != nil {
		return err
	}
	return administered(ctx, cmd, func(c *piv.Card) error {
		if err := confirmObject(ctx, cmd, c, object); err != nil {
			return err
		}
		return c.PutObject(ctx, object, value)
	})
}

// confirmObject asks before replacing an object that holds something, or
// that the PIN guards and so may.
func confirmObject(ctx context.Context, cmd *cli.Command, c *piv.Card, object tlv.Tag) error {
	value, err := c.Object(ctx, object)
	switch {
	case errors.Is(err, iso7816.ErrSecurityNotSatisfied):
		return confirm(cmd, fmt.Sprintf("replace %s, which the PIN guards?", objectName(object)))
	case errors.Is(err, iso7816.ErrFileNotFound): // piv.ErrEmpty too
		return nil
	case err != nil:
		return err
	}
	return confirm(cmd, fmt.Sprintf("replace the %d bytes of %s?", len(value), objectName(object)))
}
