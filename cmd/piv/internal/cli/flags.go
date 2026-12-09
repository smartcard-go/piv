package cli

import (
	"crypto"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/smartcard-go/iso7816/tlv"
	"github.com/spf13/cobra"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/cmd/piv/internal/clierr"
)

const slotHelp = "SLOT is a key reference in hex: 9a PIV authentication, 9c digital signature, " +
	"9d key management, 9e card authentication, or 82 to 95, the retired key management keys."

var (
	hashMap = map[string]crypto.Hash{
		"sha256":   crypto.SHA256,
		"sha384":   crypto.SHA384,
		"sha512":   crypto.SHA512,
		"sha3-256": crypto.SHA3_256,
		"sha3-384": crypto.SHA3_384,
		"sha3-512": crypto.SHA3_512,
	}
	keyAlgMap = map[string]piv.Algorithm{
		"rsa1024": piv.RSA1024,
		"rsa2048": piv.RSA2048,
		"rsa3072": piv.RSA3072,
		"eccp256": piv.ECCP256,
		"eccp384": piv.ECCP384,
	}
	symAlgMap = map[string]piv.Algorithm{
		"3des":   piv.TripleDES,
		"aes128": piv.AES128,
		"aes192": piv.AES192,
		"aes256": piv.AES256,
	}
)

func sortedNames[V any](m map[string]V) string {
	return strings.Join(slices.Sorted(maps.Keys(m)), ", ")
}

// hashFlag is a typed pflag.Value for --hash.
type hashFlag struct {
	name string
	val  crypto.Hash
}

func newHashFlag() *hashFlag { return &hashFlag{name: "sha256", val: crypto.SHA256} }

func (f *hashFlag) String() string { return f.name }
func (f *hashFlag) Type() string   { return "HASH" }
func (f *hashFlag) Set(s string) error {
	h, ok := hashMap[s]
	if !ok {
		return clierr.Usage("--hash %q: one of %s", s, sortedNames(hashMap))
	}
	f.name, f.val = s, h
	return nil
}

// keyAlgFlag is a typed pflag.Value for keys generate --algorithm.
type keyAlgFlag struct {
	name string
	val  piv.Algorithm
}

func newKeyAlgFlag() *keyAlgFlag { return &keyAlgFlag{name: "eccp256", val: piv.ECCP256} }

func (f *keyAlgFlag) String() string { return f.name }
func (f *keyAlgFlag) Type() string   { return "ALGORITHM" }
func (f *keyAlgFlag) Set(s string) error {
	alg, ok := keyAlgMap[s]
	if !ok {
		return clierr.Usage("--algorithm %q: one of %s", s, sortedNames(keyAlgMap))
	}
	f.name, f.val = s, alg
	return nil
}

// symAlgFlag is a typed pflag.Value for --admin-algorithm and --sym-algorithm.
type symAlgFlag struct {
	flagName string
	name     string
	val      piv.Algorithm
}

func newSymAlgFlag(flagName string) *symAlgFlag { return &symAlgFlag{flagName: flagName} }

func (f *symAlgFlag) String() string { return f.name }
func (f *symAlgFlag) Type() string   { return "ALGORITHM" }
func (f *symAlgFlag) Set(s string) error {
	if s == "" {
		f.name, f.val = "", 0
		return nil
	}
	alg, ok := symAlgMap[s]
	if !ok {
		return clierr.Usage("%s %q: one of %s", f.flagName, s, sortedNames(symAlgMap))
	}
	f.name, f.val = s, alg
	return nil
}

// fingerFlag is a typed pflag.Value for access verify-finger --finger.
type fingerFlag struct {
	name string
	ref  piv.Reference
}

func newFingerFlag() *fingerFlag { return &fingerFlag{name: "primary", ref: piv.PrimaryFingerOCC} }

func (f *fingerFlag) String() string { return f.name }
func (f *fingerFlag) Type() string   { return "FINGER" }
func (f *fingerFlag) Set(s string) error {
	switch s {
	case "primary":
		f.name, f.ref = s, piv.PrimaryFingerOCC
	case "secondary":
		f.name, f.ref = s, piv.SecondaryFingerOCC
	default:
		return clierr.Usage("--finger %q: primary or secondary", s)
	}
	return nil
}

// adminAlgFlags binds --admin-algorithm and the hidden legacy alias --management-algorithm.
type adminAlgFlags struct {
	admin  *symAlgFlag
	legacy *symAlgFlag
}

func bindAdminAlgFlags(cmd *cobra.Command) *adminAlgFlags {
	af := &adminAlgFlags{
		admin:  newSymAlgFlag("--admin-algorithm"),
		legacy: newSymAlgFlag("--management-algorithm"),
	}
	cmd.Flags().Var(af.admin, "admin-algorithm",
		"the administration key's ALGORITHM: "+sortedNames(symAlgMap)+"; by default, the one its length says, AES-192 then 3DES for 24 bytes")
	cmd.Flags().Var(af.legacy, "management-algorithm", "alias for --admin-algorithm")
	_ = cmd.Flags().MarkHidden("management-algorithm")
	_ = cmd.RegisterFlagCompletionFunc("admin-algorithm", completeSymAlgs)
	return af
}

func (af *adminAlgFlags) algorithm() piv.Algorithm {
	if af.admin.val != 0 {
		return af.admin.val
	}
	return af.legacy.val
}

// parseSlotArg parses a positional SLOT argument, requiring its hex key reference.
func parseSlotArg(cmd *cobra.Command, args []string) (piv.Slot, error) {
	if len(args) == 0 || args[0] == "" {
		return 0, clierr.Usage("give a SLOT, such as 9a; see %s --help", cmd.CommandPath())
	}
	arg := args[0]
	var s piv.Slot
	if err := s.UnmarshalText([]byte(arg)); err != nil {
		return 0, clierr.Usage("%q is not a slot: %s", arg, slotHelp)
	}
	if _, err := hex.DecodeString(arg); err != nil {
		return 0, clierr.Usage("give %s as its key reference, %02x", arg, byte(s))
	}
	return s, nil
}

// parseTag reads a data object tag in hex, such as 5fc102 or 0x7e.
func parseTag(s string) (tlv.Tag, bool) {
	n, err := strconv.ParseUint(strings.TrimPrefix(s, "0x"), 16, 32)
	return tlv.Tag(n), err == nil && n > 0
}

func argAt(args []string, i int) string {
	if i < len(args) {
		return args[i]
	}
	return ""
}

func flagUsageError(cmd *cobra.Command, err error) error {
	if clierr.ExitCode(err) == clierr.ExitUsage {
		return err
	}
	return clierr.Usage("%s; see %s --help", err.Error(), cmd.CommandPath())
}

func bindHashFlag(cmd *cobra.Command) *hashFlag {
	hf := newHashFlag()
	cmd.Flags().Var(hf, "hash", fmt.Sprintf("the HASH: %s", sortedNames(hashMap)))
	_ = cmd.RegisterFlagCompletionFunc("hash", completeHashes)
	return hf
}
