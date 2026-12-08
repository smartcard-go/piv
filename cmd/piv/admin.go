package main

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"
	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
)

// administrationAlgorithms are what --management-algorithm names.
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

var administrationFlags = []cli.Flag{
	&cli.StringFlag{
		Name: "management-algorithm",
		Usage: "the administration key's `ALGORITHM`: " + names(administrationAlgorithms) +
			"; by default, the one its length says, AES-192 then 3DES for 24 bytes",
	},
}

// administrationKey reads the administration key, in hex, from
// PIV_MANAGEMENT_KEY or the terminal. The caller clears it.
func administrationKey() ([]byte, error) {
	text, err := secret("PIV_MANAGEMENT_KEY", "management key (hex): ")
	defer clear(text)
	if err != nil {
		return nil, err
	}
	key := make([]byte, hex.DecodedLen(len(text)))
	if _, err := hex.Decode(key, text); err != nil {
		clear(key)
		return nil, fmt.Errorf("the management key is not hex: %w", err)
	}
	return key, nil
}

// administer authenticates the administrator with key: with the algorithm
// --management-algorithm names, or the one key's length says.
func administer(ctx context.Context, cmd *cli.Command, c *piv.Card, key []byte) error {
	if name := cmd.String("management-algorithm"); name != "" {
		alg, ok := administrationAlgorithms[name]
		if !ok {
			return fmt.Errorf("--management-algorithm %q: one of %s", name, names(administrationAlgorithms))
		}
		return explainAdministration(c.AuthenticateAdministrator(ctx, alg, key))
	}
	var tries []piv.Algorithm
	switch len(key) {
	case 16:
		tries = []piv.Algorithm{piv.AES128}
	case 24:
		tries = []piv.Algorithm{piv.AES192, piv.TripleDES}
	case 32:
		tries = []piv.Algorithm{piv.AES256}
	default:
		return fmt.Errorf("a management key of %d bytes: 16, 24 or 32", len(key))
	}
	var err error
	for _, alg := range tries {
		// Another algorithm than the card's is refused at the first exchange,
		// before any key is tried: with 6A86, as SP 800-73-5 §3.2.4 has it, or
		// 6A80, as some cards answer. A wrong key fails later, with 6982.
		err = c.AuthenticateAdministrator(ctx, alg, key)
		if !errors.Is(err, iso7816.ErrIncorrectP1P2) && !errors.Is(err, iso7816.ErrIncorrectData) {
			break
		}
	}
	return explainAdministration(err)
}

func explainAdministration(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, iso7816.ErrSecurityNotSatisfied):
		return errors.New("the card does not take that management key")
	case errors.Is(err, iso7816.ErrIncorrectP1P2), errors.Is(err, iso7816.ErrIncorrectData):
		return fmt.Errorf("the card refuses the management key's algorithm, or its exchange: set --management-algorithm (%w)", err)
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
		if err := administer(ctx, cmd, c, key); err != nil {
			return err
		}
		return fn(c)
	})
}

func slotArg(cmd *cli.Command) (piv.Slot, error) {
	var s piv.Slot
	err := s.UnmarshalText([]byte(cmd.StringArg("slot")))
	return s, err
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
		return fmt.Errorf("--algorithm %q: one of %s", cmd.String("algorithm"), names(keyAlgorithms))
	}
	var der []byte
	err = administered(ctx, cmd, func(c *piv.Card) error {
		key, err := c.GenerateKey(ctx, slot, alg)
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

func keyGenerateCommand() *cli.Command {
	return &cli.Command{
		Name:      "generate",
		Usage:     "generate a key pair in SLOT, 9A, 9C, 9D or 9E, and write its public key as PEM",
		ArgsUsage: "SLOT",
		Description: "The key replaces the slot's; its certificate is left as it was. The card's " +
			"management key is read, in hex, from PIV_MANAGEMENT_KEY or asked for without echo.",
		Arguments: []cli.Argument{&cli.StringArg{Name: "slot"}},
		Flags: append([]cli.Flag{
			&cli.StringFlag{Name: "algorithm", Value: "eccp256", Usage: "the key's `ALGORITHM`: " + names(keyAlgorithms)},
			outFlag,
		}, administrationFlags...),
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
	return 0, fmt.Errorf("%q is not an object: a tag in hex, or one of %s", cmd.StringArg("object"), names(objects))
}

func objectCommand() *cli.Command {
	desc := "OBJECT is a tag in hex, such as 5fc102, or one of " + names(objects) + ". " +
		"A value is the object's, without the 53 (or 7E, 7F61) it is wrapped in."
	return &cli.Command{
		Name:        "object",
		Usage:       "the card's data objects: list, show, get and put",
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
				Arguments: []cli.Argument{&cli.StringArg{Name: "object"}},
				Action:    objectShow,
			},
			{
				Name:      "get",
				Usage:     "write OBJECT's value",
				ArgsUsage: "OBJECT",
				Arguments: []cli.Argument{&cli.StringArg{Name: "object"}},
				Flags:     []cli.Flag{outFlag},
				Action:    objectGet,
			},
			{
				Name:        "put",
				Usage:       "replace OBJECT's value with FILE's, or standard input's",
				ArgsUsage:   "OBJECT [FILE]",
				Description: desc + " The card's management key is read, in hex, from PIV_MANAGEMENT_KEY or asked for.",
				Arguments:   []cli.Argument{&cli.StringArg{Name: "object"}, &cli.StringArg{Name: "file"}},
				Flags: append([]cli.Flag{
					&cli.StringFlag{Name: "json", Usage: "write the object as `FILE`'s JSON has it, as show writes it"},
				}, administrationFlags...),
				Action: objectPut,
			},
		},
	}
}

func objectList(ctx context.Context, cmd *cli.Command) error {
	type row struct {
		tag  tlv.Tag
		name string
	}
	var rows []row
	for name, tag := range objects {
		rows = append(rows, row{tag, name})
	}
	slices.SortFunc(rows, func(a, b row) int { return strings.Compare(a.name, b.name) })
	for s := range piv.Slots() {
		tag, _ := s.CertificateObject()
		rows = append(rows, row{tag, "certificate " + s.String()})
	}
	return onCard(ctx, cmd, func(c *piv.Card) error {
		tw := tabwriter.NewWriter(cmd.Root().Writer, 0, 4, 2, ' ', 0)
		for _, r := range rows {
			value, err := c.Object(ctx, r.tag)
			switch {
			case errors.Is(err, iso7816.ErrSecurityNotSatisfied):
				_, _ = fmt.Fprintf(tw, "%v\t%s\tthe PIN guards it\n", r.tag, r.name)
			case errors.Is(err, piv.ErrEmpty):
				_, _ = fmt.Fprintf(tw, "%v\t%s\tempty\n", r.tag, r.name)
			case errors.Is(err, iso7816.ErrFileNotFound):
			case err != nil:
				return err
			default:
				_, _ = fmt.Fprintf(tw, "%v\t%s\t%d bytes\n", r.tag, r.name, len(value))
			}
		}
		return tw.Flush()
	})
}

func objectGet(ctx context.Context, cmd *cli.Command) error {
	object, err := objectArg(cmd)
	if err != nil {
		return err
	}
	var value []byte
	if err := onCard(ctx, cmd, func(c *piv.Card) error {
		var err error
		value, err = c.Object(ctx, object)
		return err
	}); err != nil {
		return err
	}
	return output(cmd, value)
}

func objectPut(ctx context.Context, cmd *cli.Command) error {
	if cmd.String("json") != "" {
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
		return c.PutObject(ctx, object, value)
	})
}
