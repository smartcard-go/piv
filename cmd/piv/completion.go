package main

import (
	"context"
	"fmt"
	"io"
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
				printCandidate(cmd, c)
			}
		}
	}
}

func printCandidate(cmd *cli.Command, c candidate) {
	if c.about == "" {
		_, _ = fmt.Fprintln(cmd.Root().Writer, c.value)
		return
	}
	_, _ = fmt.Fprintf(cmd.Root().Writer, "%s:%s\n", c.value, c.about)
}

// slots are the slots, by key reference and by name.
func slots() []candidate {
	var out []candidate
	for s := range piv.Slots() {
		ref, _ := s.MarshalText()
		about := strings.TrimSuffix(strings.TrimPrefix(s.String(), string(ref)+" ("), ")")
		out = append(out, candidate{strings.ToLower(string(ref)), about})
	}
	for _, name := range []string{"authentication", "signature", "key-management", "card-authentication"} {
		out = append(out, candidate{value: name})
	}
	return out
}

// slotsOf are the slots of SP 800-73-5 part 2 §3.2.4's operations, or
// §3.3.2's generation: those that sign, those that decrypt and agree, those
// that generate.
func slotsOf(refs ...piv.Slot) candidates {
	return func() []candidate {
		return slices.DeleteFunc(slots(), func(c candidate) bool {
			var s piv.Slot
			return s.UnmarshalText([]byte(c.value)) != nil || !slices.Contains(refs, s)
		})
	}
}

var (
	signingSlots      = slotsOf(piv.SlotAuthentication, piv.SlotSignature, piv.SlotCardAuthentication)
	generationSlots   = slotsOf(piv.SlotAuthentication, piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuthentication)
	establishingSlots = func() []candidate {
		refs := []piv.Slot{piv.SlotKeyManagement}
		for n := 1; n <= 20; n++ {
			r, _ := piv.RetiredSlot(n)
			refs = append(refs, r)
		}
		return slotsOf(refs...)()
	}
)

// objectNames are the objects, by name.
func objectNames() []candidate {
	out := make([]candidate, 0, len(objects))
	for _, name := range slices.Sorted(func(yield func(string) bool) {
		for n := range objects {
			if !yield(n) {
				return
			}
		}
	}) {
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
	"--reader":               readerNames,
	"-r":                     readerNames,
	"--algorithm":            func() []candidate { return namesOf(keyAlgorithms) },
	"--hash":                 func() []candidate { return namesOf(hashes) },
	"--management-algorithm": func() []candidate { return namesOf(administrationAlgorithms) },
}

func namesOf[V fmt.Stringer](m map[string]V) []candidate {
	out := make([]candidate, 0, len(m))
	for _, k := range slices.Sorted(func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}) {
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
		if c.about == "" {
			_, _ = fmt.Fprintln(w, c.value)
		} else {
			_, _ = fmt.Fprintf(w, "%s:%s\n", c.value, c.about)
		}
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
