package cli

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/pcsc"
	"github.com/spf13/cobra"

	"github.com/smartcard-go/piv"
)

func readerNames() ([]string, error) {
	readers, err := pcsc.Readers()
	if err != nil {
		return nil, err
	}
	names := make([]string, len(readers))
	for i, r := range readers {
		names[i] = string(r)
	}
	return names, nil
}

func staticArg(fn cobrax.CompletionFunc) cobrax.ArgCompleter {
	return func() ([]string, cobra.ShellCompDirective) {
		return fn(nil, nil, "")
	}
}

func slotCompletions(filter func(piv.Slot) bool) cobrax.ArgCompleter {
	var items []string
	for s := range piv.Slots() {
		if filter != nil && !filter(s) {
			continue
		}
		ref, _ := s.MarshalText()
		items = append(items, fmt.Sprintf("%s\t%s", strings.ToLower(string(ref)), s.Name()))
	}
	return staticArg(cobrax.CompleteStatic(items...))
}

func objectCompletions() cobrax.ArgCompleter {
	items := make([]string, 0, len(pivObjectSpecs))
	for _, s := range pivObjectSpecs {
		desc := fmt.Sprintf("%s (%s)", s.specName, s.tag.String())
		if s.pin {
			desc = fmt.Sprintf("%s (%s, PIN)", s.specName, s.tag.String())
		}
		items = append(items, fmt.Sprintf("%s\t%s", s.name, desc))
	}
	return staticArg(cobrax.CompleteStatic(items...))
}

func mapCompletions[V fmt.Stringer](m map[string]V) cobrax.CompletionFunc {
	items := make([]string, 0, len(m))
	for _, k := range slices.Sorted(maps.Keys(m)) {
		items = append(items, fmt.Sprintf("%s\t%s", k, m[k].String()))
	}
	return cobrax.CompleteStatic(items...)
}

var (
	completeAllSlots          = slotCompletions(nil)
	completeSigningSlots      = slotCompletions(piv.Slot.Signing)
	completeGenerationSlots   = slotCompletions(piv.Slot.Generation)
	completeEstablishingSlots = slotCompletions(piv.Slot.KeyEstablishment)
	completeObjects           = objectCompletions()
	completeModalities        = staticArg(cobrax.CompleteStatic(
		"fingerprints\tCardholder Fingerprints (5FC103)",
		"face\tCardholder Facial Image (5FC108)",
		"iris\tCardholder Iris Images (5FC121)",
	))
	completeKeyAlgs = mapCompletions(keyAlgMap)
	completeHashes  = mapCompletions(hashMap)
	completeSymAlgs = mapCompletions(symAlgMap)
)

func registerCompletions(root *cobra.Command) {
	pemFiles := cobrax.CompleteFileExts("pem", "crt", "cer")
	cobrax.RegisterFlagCompletions(root, map[string]cobrax.CompletionFunc{
		"config":               cobrax.CompleteFileExts("yaml", "yml", "toml", "json"),
		"reader":               cobrax.CompleteReaders(readerNames),
		"sm-roots":             pemFiles,
		"roots":                pemFiles,
		"intermediates":        pemFiles,
		"crl":                  cobrax.CompleteFileExts("crl", "pem", "der"),
		"public":               cobrax.CompleteFileExts("pem", "pub", "crt", "cer"),
		"from-json":            cobrax.CompleteFileExts("json"),
		"out":                  cobrax.CompleteFileExts(),
		"algorithm":            completeKeyAlgs,
		"hash":                 completeHashes,
		"admin-algorithm":      completeSymAlgs,
		"management-algorithm": completeSymAlgs,
		"sym-algorithm":        completeSymAlgs,
		"finger": cobrax.CompleteStatic(
			"primary\tprimary finger OCC",     //nolint:dupword // Cobra "value\tdescription" completion syntax
			"secondary\tsecondary finger OCC", //nolint:dupword // Cobra "value\tdescription" completion syntax
		),
		"subject": cobra.NoFileCompletions,
		"days":    cobra.NoFileCompletions,
		"index":   cobra.NoFileCompletions,
	})
	cobrax.ApplyNoFileCompletions(root)
}
