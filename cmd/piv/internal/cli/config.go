package cli

import (
	"os"
	"slices"
	"strconv"

	clikitcfg "github.com/smartcard-go/clikit/config"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/spf13/cobra"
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
		RunE: func(cmd *cobra.Command, _ []string) error {
			s := sheet.New(cmd.OutOrStdout())
			cfgFile := a.ConfigUsed
			if cfgFile == "" {
				cfgFile = "(none)"
			}
			s.Row("Config file", cfgFile)
			if a.Reader != "" {
				s.Row("Reader", a.Reader)
			}
			s.Row("Verbose", strconv.FormatBool(a.Verbose))
			s.Row("Trace", strconv.FormatBool(a.Trace))
			s.Row("Secure", strconv.FormatBool(a.Secure))
			s.Row("Pair", strconv.FormatBool(a.Pair))
			if a.SMRoots != "" {
				s.Row("SM roots", a.SMRoots)
			}
			if a.InsecureSM {
				s.Row("Insecure SM", "true")
			}
			s.Row("Extended", strconv.FormatBool(a.Extended))
			return s.Flush()
		},
	})
	return cmd
}
