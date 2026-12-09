package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/smartcard-go/iso7816/tlv"
	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
)

func objectCommand() *cli.Command {
	desc := "OBJECT is a tag in hex, such as 5fc102, or one of " + names(objects) + ". " +
		"A value is the object's, without the 53 (or 7E, 7F61) it is wrapped in."
	return &cli.Command{
		Name:        "objects",
		Aliases:     []string{"object"},
		Usage:       "read and write the card's data objects",
		Description: desc,
		Commands: []*cli.Command{
			{
				Name:   "list",
				Usage:  "list the objects the card holds, and their sizes",
				Action: objectList,
			},
			{
				Name:      "show",
				Usage:     "show OBJECT decoded, every element named",
				ArgsUsage: "OBJECT",
				Description: "OBJECT is one of " + names(typedObjects) + ". One the PIN guards asks for " +
					"it, or reads PIV_PIN.",
				Arguments:     []cli.Argument{&cli.StringArg{Name: "object"}},
				ShellComplete: completeArgs(objectNames),
				Action:        objectShow,
			},
			{
				Name:          "export",
				Usage:         "write OBJECT's value",
				ArgsUsage:     "OBJECT",
				Arguments:     []cli.Argument{&cli.StringArg{Name: "object"}},
				ShellComplete: completeArgs(objectNames),
				Flags:         []cli.Flag{outFlag()},
				Action:        objectGet,
			},
			{
				Name:          "import",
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

// objects are the data objects of SP 800-73-5 part 1 table 3, by the names
// the command gives them: those of typedObjects, each by its type's tag.
var objects = func() map[string]tlv.Tag {
	m := make(map[string]tlv.Tag, len(typedObjects))
	for name, t := range typedObjects {
		m[name] = t.fresh().Tag()
	}
	return m
}()

// objectArg is the object the OBJECT argument names, or gives in hex.
func objectArg(cmd *cli.Command) (tlv.Tag, error) {
	name := strings.ToLower(cmd.StringArg("object"))
	if name == "" {
		return 0, usage("give an OBJECT, such as chuid; piv objects list lists those the card holds")
	}
	if t, ok := objects[name]; ok {
		return t, nil
	}
	if t, ok := parseTag(name); ok {
		return t, nil
	}
	return 0, usage("%q is not an object: a tag in hex, or one of %s", cmd.StringArg("object"), names(objects))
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
		value, err = readGuarded(ctx, c, &prompt, object, func() ([]byte, error) { return c.Object(ctx, object) })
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
	case errors.Is(err, piv.ErrSecurityNotSatisfied):
		return confirm(cmd, fmt.Sprintf("replace %s, which the PIN guards?", objectName(object)))
	case errors.Is(err, piv.ErrNotFound): // piv.ErrEmpty too
		return nil
	case err != nil:
		return err
	}
	return confirm(cmd, fmt.Sprintf("replace the %d bytes of %s?", len(value), objectName(object)))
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
		out := []objectJSON{}
		for _, r := range rows {
			value, err := c.Object(ctx, r.tag)
			o := objectJSON{Tag: r.tag.String(), Name: r.name}
			switch {
			case errors.Is(err, piv.ErrSecurityNotSatisfied):
				o.Status = "guarded"
			case errors.Is(err, piv.ErrEmpty):
				o.Status = "empty"
			case errors.Is(err, piv.ErrNotFound):
				continue
			case err != nil:
				return err
			default:
				o.Status, o.Size = "present", len(value)
			}
			out = append(out, o)
		}
		return report(cmd, out, func(w io.Writer) error {
			s := newSheet(w)
			s.header("tag", "object", "contents")
			for _, o := range out {
				what := map[string]string{"guarded": "PIN protected", "empty": "empty"}[o.Status]
				if o.Status == "present" {
					what = fmt.Sprintf("%d bytes", o.Size)
				}
				s.row(o.Tag, o.Name, what)
			}
			return s.flush()
		})
	})
}

// objectName is the name the command gives the object tagged t, or its tag.
func objectName(t tlv.Tag) string {
	for name, tag := range objects {
		if tag == t {
			return name
		}
	}
	return t.String()
}

func objectShow(ctx context.Context, cmd *cli.Command) error {
	name := strings.ToLower(cmd.StringArg("object"))
	if tag, ok := parseTag(name); ok { // a tag in hex: a certificate's, or by the name it has
		if s, ok := slotOfObject(tag); ok {
			return showCertificateObject(ctx, cmd, s)
		}
		for n, t := range objects {
			if t == tag {
				name = n
			}
		}
	}
	if t, ok := typedObjects[name]; ok {
		return showTyped(ctx, cmd, t)
	}
	if slot, ok := strings.CutPrefix(name, "cert-"); ok {
		return usage("a slot's certificate is shown by piv certificates show %s", slot)
	}
	return usage("%q is not an object: one of %s", cmd.StringArg("object"), names(typedObjects))
}

// typed is how the command reads and writes one of package piv's data
// objects as JSON.
type typed struct {
	get   func(context.Context, *piv.Card) (any, error)
	fresh func() piv.DataObject // a new, empty one, for JSON to fill
}

func typedOf[T any, P piv.DataObjectPtr[T]]() typed {
	return typed{
		get:   func(ctx context.Context, c *piv.Card) (any, error) { return c.Get[T, P](ctx) },
		fresh: func() piv.DataObject { return P(new(T)) },
	}
}

// typedObjects are the objects show and put --json know, by name.
var typedObjects = map[string]typed{
	"capability":          typedOf[piv.CapabilityContainer](),
	"chuid":               typedOf[piv.CHUID](),
	"fingerprints":        typedOf[piv.Fingerprints](),
	"security-object":     typedOf[piv.SecurityObject](),
	"facial-image":        typedOf[piv.FacialImage](),
	"printed-information": typedOf[piv.PrintedInformation](),
	"discovery":           typedOf[piv.Discovery](),
	"key-history":         typedOf[piv.KeyHistory](),
	"iris-images":         typedOf[piv.IrisImages](),
	"biometric-group":     typedOf[piv.BiometricGroup](),
	"sm-signer":           typedOf[piv.SecureMessagingSigner](),
	"pairing-code":        typedOf[piv.PairingCode](),
}

func typedArg(cmd *cli.Command) (typed, error) {
	name := strings.ToLower(cmd.StringArg("object"))
	t, ok := typedObjects[name]
	if !ok {
		return typed{}, usage("%q is not an object: one of %s", cmd.StringArg("object"), names(typedObjects))
	}
	return t, nil
}

// parseTag reads a tag in hex, such as 5fc102.
func parseTag(s string) (tlv.Tag, bool) {
	n, err := strconv.ParseUint(strings.TrimPrefix(s, "0x"), 16, 32)
	return tlv.Tag(n), err == nil && n > 0
}

func showTyped(ctx context.Context, cmd *cli.Command, t typed) error {
	var prompt pinPrompt
	return onCard(ctx, cmd, func(c *piv.Card) error {
		v, err := readGuarded(ctx, c, &prompt, t.fresh().Tag(), func() (any, error) { return t.get(ctx, c) })
		if err != nil {
			return prompt.explain(err)
		}
		object, _ := v.(piv.DataObject)
		note := piv.Conformance(object) // shown, with what it lacks
		if note != nil && asJSON(cmd) { // the JSON is the object's alone
			_, _ = fmt.Fprintf(cmd.Root().ErrWriter, "note: %s\n", reason(note))
		}
		if record, modality, ok := recordOf(v); ok {
			out, err := describeRecord(modality, record)
			if err != nil {
				return err
			}
			return report(cmd, out, func(w io.Writer) error {
				if err := out.write(w); err != nil {
					return err
				}
				return writeConformance(w, note)
			})
		}
		return report(cmd, v, func(w io.Writer) error {
			if err := writeTree(w, describeObject(v), verbose(cmd)); err != nil {
				return err
			}
			return writeConformance(w, note)
		})
	})
}

// showCertificateObject breaks slot s's certificate object down.
func showCertificateObject(ctx context.Context, cmd *cli.Command, s piv.Slot) error {
	tag, _ := s.CertificateObject()
	return onCard(ctx, cmd, func(c *piv.Card) error {
		value, err := c.Object(ctx, tag)
		if err != nil {
			return explained{msg: fmt.Sprintf("slot %v holds no certificate", s), err: err}
		}
		cert, certErr := c.Certificate(ctx, s)
		if certErr == nil && asJSON(cmd) {
			return report(cmd, certificateOf(c, s, cert, true), nil)
		}
		return writeTree(cmd.Root().Writer, describeCertificateObject(s, value, cert, certErr), verbose(cmd))
	})
}

// recordOf is v's CBEFF record and modality, where v is one of the
// biometric objects.
func recordOf(v any) (record []byte, modality string, ok bool) {
	switch o := v.(type) {
	case *piv.Fingerprints:
		return o.Record, "fingerprints", true
	case *piv.FacialImage:
		return o.Record, "face", true
	case *piv.IrisImages:
		return o.Record, "iris", true
	}
	return nil, "", false
}

// verifyPrimary asks for the card's primary PIN and verifies it.
func verifyPrimary(ctx context.Context, c *piv.Card, prompt *pinPrompt) error {
	ref, err := c.PrimaryPIN(ctx)
	if err != nil {
		return err
	}
	pin, err := prompt.ask(ctx, ref)
	defer clear(pin)
	if err != nil {
		return err
	}
	return c.VerifyPIN(ctx, ref, pin)
}

// readGuarded runs read, which reads object, and, where the card answers
// that the PIN guards it, asks for the PIN, verifies it, and runs read
// again. An object the card does not hold, or holds empty, it says so of.
func readGuarded[T any](ctx context.Context, c *piv.Card, prompt *pinPrompt, object tlv.Tag, read func() (T, error)) (T, error) {
	v, err := read()
	if errors.Is(err, piv.ErrSecurityNotSatisfied) {
		if err = verifyPrimary(ctx, c, prompt); err == nil {
			v, err = read()
		}
	}
	return v, notHeld(object, err)
}

// notHeld says, in the command's words, that the card does not hold object,
// or holds it empty, where err is that; and is err otherwise.
func notHeld(object tlv.Tag, err error) error {
	switch {
	case errors.Is(err, piv.ErrEmpty):
		return explained{msg: fmt.Sprintf("the card's %s (%v) is empty", objectName(object), object), err: err}
	case errors.Is(err, piv.ErrNotFound):
		return explained{msg: fmt.Sprintf("the card holds no %s (%v)", objectName(object), object), err: err}
	}
	return err
}

func objectPutJSON(ctx context.Context, cmd *cli.Command) error {
	t, err := typedArg(cmd)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(cmd.String("from-json"))
	if err != nil {
		return err
	}
	v := t.fresh()
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", cmd.String("from-json"), err)
	}
	if _, err := v.MarshalBinary(); err != nil {
		return err // before the administration key is asked for
	}
	return administered(ctx, cmd, func(c *piv.Card) error {
		if err := confirmObject(ctx, cmd, c, v.Tag()); err != nil {
			return err
		}
		return c.Put(ctx, v)
	})
}
