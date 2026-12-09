package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/smartcard-go/pcsc"
	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
)

// A candidate is a completion: a value, and what it is, which zsh, fish and
// PowerShell show beside it.
type candidate struct{ value, about string }

// candidates are the values one argument takes.
type candidates func() []candidate

// completeArgs completes a command's arguments: each with its candidates, in
// order, and its flags as urfave/cli does.
func completeArgs(args ...candidates) cli.ShellCompleteFunc {
	return func(ctx context.Context, cmd *cli.Command) {
		given := cmd.Args().Slice()
		if n := len(given); n > 0 && strings.HasPrefix(given[n-1], "-") {
			cli.DefaultCompleteWithFlags(ctx, cmd)
			return
		}
		if i := len(given); i < len(args) {
			for _, c := range args[i]() {
				printCandidate(cmd.Root().Writer, c)
			}
		}
	}
}

// printCandidate writes c as a shell's completion reads it: the value, and
// after a colon what it is.
func printCandidate(w io.Writer, c candidate) {
	if c.about == "" {
		_, _ = fmt.Fprintln(w, c.value)
		return
	}
	_, _ = fmt.Fprintf(w, "%s:%s\n", c.value, c.about)
}

// slots are the slots, by the key references SP 800-73-5 part 1 table 5
// gives them.
func slots() []candidate {
	var out []candidate
	for s := range piv.Slots() {
		ref, _ := s.MarshalText()
		out = append(out, candidate{strings.ToLower(string(ref)), nameWithoutCode(s)})
	}
	return out
}

// slotsWhere are the slots of SP 800-73-5 part 2 §3.2.4's operations, or
// §3.3.2's generation, as is says: those that sign, those that decrypt and
// agree, those that generate.
func slotsWhere(is func(piv.Slot) bool) candidates {
	return func() []candidate {
		return slices.DeleteFunc(slots(), func(c candidate) bool {
			var s piv.Slot
			return s.UnmarshalText([]byte(c.value)) != nil || !is(s)
		})
	}
}

var (
	signingSlots      = slotsWhere(piv.Slot.Signing)
	generationSlots   = slotsWhere(piv.Slot.Generation)
	establishingSlots = slotsWhere(piv.Slot.KeyEstablishment)
)

// objectNames are the objects, by name.
func objectNames() []candidate {
	out := make([]candidate, 0, len(objects))
	for _, name := range slices.Sorted(maps.Keys(objects)) {
		out = append(out, candidate{name, objects[name].String()})
	}
	return out
}

func modalityNames() []candidate {
	return []candidate{{"fingerprints", "minutiae"}, {"face", "the facial image"}, {"iris", "the iris images"}}
}

// files completes nothing, so that the shell completes a file name.
func files() []candidate { return nil }

// readerNames are the readers attached, by name: what --reader takes.
func readerNames() []candidate {
	readers, err := pcsc.Readers()
	if err != nil {
		return nil
	}
	out := make([]candidate, len(readers))
	for i, r := range readers {
		out[i] = candidate{string(r), fmt.Sprintf("reader %d", i)}
	}
	return out
}

// completionFlag is what the shells' completion scripts end a request with.
const completionFlag = "--generate-shell-completion"

// flagValues are the values of the flags whose values the command knows.
var flagValues = map[string]candidates{
	"--reader":          readerNames,
	"-r":                readerNames,
	"--algorithm":       func() []candidate { return namesOf(keyAlgorithms) },
	"--hash":            func() []candidate { return namesOf(hashes) },
	"--admin-algorithm": func() []candidate { return namesOf(administrationAlgorithms) },
}

func namesOf[V fmt.Stringer](m map[string]V) []candidate {
	out := make([]candidate, 0, len(m))
	for _, k := range slices.Sorted(maps.Keys(m)) {
		out = append(out, candidate{k, m[k].String()})
	}
	return out
}

// completeFlagValue answers a completion request whose last word is a flag
// waiting for its value, which urfave/cli leaves unanswered, and reports
// whether args was one.
func completeFlagValue(args []string, w io.Writer) bool {
	n := len(args)
	if n < 2 || args[n-1] != completionFlag {
		return false
	}
	values, ok := flagValues[args[n-2]]
	if !ok {
		return false
	}
	for _, c := range values() {
		printCandidate(w, c)
	}
	return true
}

// shownObjects are what object show takes: the objects, and the
// certificate objects by slot.
func shownObjects() []candidate {
	out := objectNames()
	for s := range piv.Slots() {
		ref, _ := s.MarshalText()
		out = append(out, candidate{"cert-" + strings.ToLower(string(ref)), "the certificate of " + s.String()})
	}
	return out
}

// keepCompletionOrder has zsh offer the candidates in the order piv gives
// them, such as the four slots every card has before the retired ones,
// rather than sorted: urfave's zsh script describes them with _describe,
// which sorts, and -V keeps them as they come.
func keepCompletionOrder(completion *cli.Command) {
	for _, shell := range completion.Commands {
		if shell.Name != "zsh" || shell.Action == nil {
			continue
		}
		render := shell.Action
		shell.Action = func(ctx context.Context, cmd *cli.Command) error {
			var b bytes.Buffer
			w := cmd.Root().Writer
			cmd.Root().Writer = &b
			err := render(ctx, cmd)
			cmd.Root().Writer = w
			if err != nil {
				return err
			}
			_, err = io.WriteString(w, strings.Replace(b.String(), "_describe 'values'", "_describe -V 'values'", 1))
			return err
		}
	}
}
