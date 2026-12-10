package cli

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/smartcard-go/pcsc"
	"github.com/spf13/cobra"

	"github.com/smartcard-go/piv"
)

type argCompleter func() ([]string, cobra.ShellCompDirective)

// completeArgs builds a Cobra ValidArgsFunction completing each positional
// argument in turn and disabling file completion beyond the last argument.
func completeArgs(completers ...argCompleter) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(_ *cobra.Command, args []string, _ string) ([]string, cobra.ShellCompDirective) {
		if len(args) < len(completers) {
			return completers[len(args)]()
		}
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
}

func completeFiles() ([]string, cobra.ShellCompDirective) {
	return nil, cobra.ShellCompDirectiveDefault
}

func completeSlotsWhere(filter func(piv.Slot) bool) argCompleter {
	return func() ([]string, cobra.ShellCompDirective) {
		var out []string
		for s := range piv.Slots() {
			if filter != nil && !filter(s) {
				continue
			}
			ref, _ := s.MarshalText()
			out = append(out, fmt.Sprintf("%s\t%s", strings.ToLower(string(ref)), s.Name()))
		}
		return out, cobra.ShellCompDirectiveNoFileComp
	}
}

var (
	completeAllSlots          = completeSlotsWhere(nil)
	completeSigningSlots      = completeSlotsWhere(piv.Slot.Signing)
	completeGenerationSlots   = completeSlotsWhere(piv.Slot.Generation)
	completeEstablishingSlots = completeSlotsWhere(piv.Slot.KeyEstablishment)
)

func completeObjects() ([]string, cobra.ShellCompDirective) {
	out := make([]string, 0, len(pivObjectSpecs))
	for _, s := range pivObjectSpecs {
		desc := fmt.Sprintf("%s (%s)", s.specName, s.tag.String())
		if s.pin {
			desc = fmt.Sprintf("%s (%s, PIN)", s.specName, s.tag.String())
		}
		out = append(out, fmt.Sprintf("%s\t%s", s.name, desc))
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

func completeModalities() ([]string, cobra.ShellCompDirective) {
	return []string{
		"fingerprints\tCardholder Fingerprints (5FC103)",
		"face\tCardholder Facial Image (5FC108)",
		"iris\tCardholder Iris Images (5FC121)",
	}, cobra.ShellCompDirectiveNoFileComp
}

func completeReaders(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	readers, err := pcsc.Readers()
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	out := make([]string, len(readers))
	for i, r := range readers {
		out[i] = fmt.Sprintf("%s\treader %d", string(r), i)
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

func completeMap[V fmt.Stringer](m map[string]V) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
		out := make([]string, 0, len(m))
		for _, k := range slices.Sorted(maps.Keys(m)) {
			out = append(out, fmt.Sprintf("%s\t%s", k, m[k].String()))
		}
		return out, cobra.ShellCompDirectiveNoFileComp
	}
}

var (
	completeKeyAlgs = completeMap(keyAlgMap)
	completeHashes  = completeMap(hashMap)
	completeSymAlgs = completeMap(symAlgMap)
)

func completeFingers(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return []string{
		"primary\tprimary finger OCC",
		"secondary\tsecondary finger OCC",
	}, cobra.ShellCompDirectiveNoFileComp
}
