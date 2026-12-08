package main

import (
	"context"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/smartcard-go/iso7816"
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
	t, err := typedArg(cmd)
	if err != nil {
		return err
	}
	var prompt pinPrompt
	return onCard(ctx, cmd, func(c *piv.Card) error {
		v, err := t.get(ctx, c)
		if errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
			// The PIN guards it: ask, verify, and read it again.
			if err = verifyPrimary(ctx, c, &prompt); err == nil {
				v, err = t.get(ctx, c)
			}
		}
		if err != nil {
			return prompt.explain(err)
		}
		enc := json.NewEncoder(cmd.Root().Writer)
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	})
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
		return err // before the management key is asked for
	}
	return administered(ctx, cmd, func(c *piv.Card) error {
		if err := confirmObject(ctx, cmd, c, v.Tag()); err != nil {
			return err
		}
		return c.Put(ctx, v)
	})
}
