package main

import (
	"context"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"
	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
)

// typed is how the command reads and writes one of package piv's data
// objects as JSON.
type typed struct {
	get   func(context.Context, *piv.Card) (any, error)
	fresh func() piv.DataObject // a new, empty one, for JSON to fill
}

func typedOf[T any, P interface {
	*T
	piv.DataObject
	encoding.BinaryUnmarshaler
}]() typed {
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

func objectShow(ctx context.Context, cmd *cli.Command) error {
	name := strings.ToLower(cmd.StringArg("object"))
	tag, isTag := parseTag(name)
	if isTag { // a tag in hex: by the name it has
		for n, t := range objects {
			if t == tag {
				name = n
			}
		}
	}
	if t, ok := typedObjects[name]; ok {
		return showTyped(ctx, cmd, t)
	}
	if t, ok := certificateObjects()[name]; ok {
		tag, isTag = t, true
	}
	if s, ok := slotOfObject(tag); isTag && ok {
		return showCertificateObject(ctx, cmd, s)
	}
	return usage("%q is not an object: one of %s, or cert-9a and the like for a certificate", cmd.StringArg("object"), names(typedObjects))
}

// parseTag reads a tag in hex, such as 5fc102.
func parseTag(s string) (tlv.Tag, bool) {
	n, err := strconv.ParseUint(strings.TrimPrefix(s, "0x"), 16, 32)
	return tlv.Tag(n), err == nil && n > 0
}

func showTyped(ctx context.Context, cmd *cli.Command, t typed) error {
	var prompt pinPrompt
	return onCard(ctx, cmd, func(c *piv.Card) error {
		v, err := t.get(ctx, c)
		if errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
			// The PIN guards it: ask, verify, and read it again.
			if err = verifyPrimary(ctx, c, &prompt); err == nil {
				v, err = t.get(ctx, c)
			}
		}
		var note error
		switch {
		case errors.Is(err, piv.ErrNonconformant):
			note = err // shown, with what it lacks
		case err != nil:
			return prompt.explain(err)
		}
		if record, modality, ok := recordOf(v); ok {
			out, err := describeRecord(modality, record)
			if err != nil {
				return err
			}
			return report(cmd, out, out.write)
		}
		if err := report(cmd, v, func(w io.Writer) error {
			if nodes, ok := describeObject(v); ok {
				return writeTree(w, nodes)
			}
			return writeFields(w, v)
		}); err != nil {
			return err
		}
		if note != nil {
			_, _ = fmt.Fprintf(cmd.Root().ErrWriter, "note: %s\n", strings.TrimPrefix(note.Error(), "piv: "))
		}
		return nil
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
		return writeTree(cmd.Root().Writer, describeCertificateObject(s, value, cert, certErr))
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
	prompt.ref, prompt.asked = ref, true
	pin, err := secret("PIV_PIN", fmt.Sprintf("%v: ", ref))
	if err != nil {
		return err
	}
	defer clear(pin)
	return c.Verify(ctx, ref, pin)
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
