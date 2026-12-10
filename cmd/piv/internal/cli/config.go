package cli

import (
	"io"
	"os"
	"slices"
	"strconv"

	clikitcfg "github.com/smartcard-go/clikit/config"
	"github.com/spf13/cobra"

	"github.com/smartcard-go/piv/cmd/piv/internal/render"
)

var pivForbiddenSecretKeys = slices.Concat(
	clikitcfg.DefaultForbiddenSecretKeys,
	[]string{
		"piv_management_key",
		"piv-pin", "piv-puk", "piv-admin-key", "piv-management-key",
		"card_auth_key", "card-auth-key",
		"piv_card_auth_key", "piv-card-auth-key",
		"pairing_code", "pairing-code",
		"piv_pairing_code", "piv-pairing-code",
		"new_pin", "new-pin",
		"piv_new_pin", "piv-new-pin",
		"new_puk", "new-puk",
		"piv_new_puk", "piv-new-puk",
	},
)

// ResolvedConfigJSON is the non-secret configuration summary printed by
// `piv config show`.
type ResolvedConfigJSON struct {
	ConfigFile string `json:"config_file,omitempty"`
	Reader     string `json:"reader,omitempty"`
	JSON       bool   `json:"json"`
	Verbose    bool   `json:"verbose"`
	Trace      bool   `json:"trace"`
	Secure     bool   `json:"secure"`
	Pair       bool   `json:"pair"`
	SMRoots    string `json:"sm_roots,omitempty"`
	InsecureSM bool   `json:"insecure_sm,omitempty"`
	Extended   bool   `json:"extended"`
}

func (a *App) loadConfig(cmd *cobra.Command) error {
	cfgFile := a.ConfigFile
	if cfgFile == "" && !cmd.Flags().Changed("config") {
		cfgFile = os.Getenv("PIV_CONFIG")
	}
	v, usedFile, err := clikitcfg.Load(cmd, clikitcfg.Options{
		AppName:       "piv",
		EnvPrefix:     "PIV",
		ConfigFile:    cfgFile,
		ForbiddenKeys: pivForbiddenSecretKeys,
	})
	if err != nil {
		return err
	}
	a.ConfigUsed = usedFile

	a.Reader = v.GetString("reader")
	a.JSON = v.GetBool("json")
	a.Verbose = v.GetBool("verbose")
	a.Trace = v.GetBool("trace")
	a.Secure = v.GetBool("secure")
	a.Pair = v.GetBool("pair")
	a.SMRoots = v.GetString("sm-roots")
	if a.SMRoots == "" && !cmd.Flags().Changed("sm-roots") {
		a.SMRoots = v.GetString("sm_roots")
	}
	a.Extended = v.GetBool("extended")
	// a.InsecureSM is intentionally CLI-flag-only and never loaded from config.

	a.syncSession()
	return nil
}

func (a *App) configCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "inspect resolved CLI configuration (flags, environment, and config file)",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "show",
		Short: "show active config file and resolved non-secret settings",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			out := ResolvedConfigJSON{
				ConfigFile: a.ConfigUsed,
				Reader:     a.Reader,
				JSON:       a.JSON,
				Verbose:    a.Verbose,
				Trace:      a.Trace,
				Secure:     a.Secure,
				Pair:       a.Pair,
				SMRoots:    a.SMRoots,
				InsecureSM: a.InsecureSM,
				Extended:   a.Extended,
			}
			return a.Report(&out, func(w io.Writer) error {
				s := render.NewSheet(w)
				cfgFile := out.ConfigFile
				if cfgFile == "" {
					cfgFile = "(none)"
				}
				s.Row("Config file", cfgFile)
				if out.Reader != "" {
					s.Row("Reader", out.Reader)
				}
				s.Row("JSON", strconv.FormatBool(out.JSON))
				s.Row("Verbose", strconv.FormatBool(out.Verbose))
				s.Row("Trace", strconv.FormatBool(out.Trace))
				s.Row("Secure", strconv.FormatBool(out.Secure))
				s.Row("Pair", strconv.FormatBool(out.Pair))
				if out.SMRoots != "" {
					s.Row("SM roots", out.SMRoots)
				}
				if out.InsecureSM {
					s.Row("Insecure SM", "true")
				}
				s.Row("Extended", strconv.FormatBool(out.Extended))
				return s.Flush()
			})
		},
	})
	return cmd
}
