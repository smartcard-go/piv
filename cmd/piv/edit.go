package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/smartcard-go/iso7816"
	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
)

func objectEditCommand() *cli.Command {
	return &cli.Command{
		Name:      "edit",
		Usage:     "edit OBJECT in your editor, as JSON, and write it back",
		ArgsUsage: "OBJECT",
		Description: "OBJECT is one of " + names(typedObjects) + ". The editor is $VISUAL, or $EDITOR, or vi. " +
			"An object the card does not hold starts empty; one the PIN guards asks for it. What you save is " +
			"checked against SP 800-73-5 part 1 before the administration key is asked for and it is written.",
		Arguments:     []cli.Argument{&cli.StringArg{Name: "object"}},
		ShellComplete: completeArgs(objectNames),
		Flags:         administrationFlags(),
		Action:        objectEdit,
	}
}

func objectEdit(ctx context.Context, cmd *cli.Command) error {
	t, err := typedArg(cmd)
	if err != nil {
		return err
	}
	// Read the object, releasing the card before the editor opens.
	var before any
	var prompt pinPrompt
	err = onCard(ctx, cmd, func(c *piv.Card) error {
		v, err := t.get(ctx, c)
		if errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
			if err = verifyPrimary(ctx, c, &prompt); err == nil {
				v, err = t.get(ctx, c)
			}
		}
		switch {
		case errors.Is(err, iso7816.ErrFileNotFound):
			before = t.fresh()
			return nil
		case err != nil:
			return prompt.explain(err)
		}
		before = v
		return nil
	})
	if err != nil {
		return err
	}
	original, err := json.MarshalIndent(before, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp("", "piv-"+cmd.StringArg("object")+"-*.json")
	if err != nil {
		return err
	}
	path := f.Name()
	defer func() { _ = os.Remove(path) }()
	if _, err := f.Write(append(original, '\n')); err != nil {
		return errors.Join(err, f.Close())
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := editFile(cmd, path); err != nil {
		return fmt.Errorf("the editor: %w", err)
	}
	edited, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if bytes.Equal(bytes.TrimSpace(edited), bytes.TrimSpace(original)) {
		_, err := fmt.Fprintln(cmd.Root().Writer, "no change")
		return err
	}
	v := t.fresh()
	dec := json.NewDecoder(bytes.NewReader(edited))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return usage("the edited %s: %v", cmd.StringArg("object"), err)
	}
	if _, err := v.MarshalBinary(); err != nil {
		return usage("the edited %s: %v", cmd.StringArg("object"), strings.TrimPrefix(err.Error(), "piv: "))
	}
	return administered(ctx, cmd, func(c *piv.Card) error {
		if err := c.Put(ctx, v); err != nil {
			return err
		}
		_, err := fmt.Fprintf(cmd.Root().Writer, "%s written\n", cmd.StringArg("object"))
		return err
	})
}

// editFile opens path in the user's editor, and waits for it. It is a
// variable so that the tests can edit.
var editFile = func(cmd *cli.Command, path string) error {
	editor := os.Getenv("VISUAL")
	if editor == "" {
		editor = os.Getenv("EDITOR")
	}
	if editor == "" {
		editor = "vi"
	}
	args := strings.Fields(editor)                                                     // such as "code --wait"
	e := exec.CommandContext(context.Background(), args[0], append(args[1:], path)...) //nolint:gosec // the user's own editor
	e.Stdin, e.Stdout, e.Stderr = os.Stdin, os.Stdout, cmd.Root().ErrWriter
	return e.Run()
}
