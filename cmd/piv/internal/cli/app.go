// Package cli implements the piv command-line interface using Cobra and pflag.
// Every command is wired onto an *App instance with no package-level mutable
// state so tests run cleanly in isolation.
package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"

	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/clikit/termio"
	"github.com/spf13/cobra"

	"github.com/smartcard-go/piv/cmd/piv/internal/clierr"
	"github.com/smartcard-go/piv/cmd/piv/internal/pki"
	"github.com/smartcard-go/piv/cmd/piv/internal/session"
	"github.com/smartcard-go/piv/cmd/piv/internal/version"
)

// App holds the CLI's injectable dependencies, streams, and global flag values.
type App struct {
	In        io.Reader
	Out       io.Writer
	Err       io.Writer
	Session   *session.Session
	FetchCRL  pki.FetchCRLFunc
	FetchOCSP pki.FetchOCSPFunc

	// Global flags bound via Cobra PersistentFlags.
	ConfigFile string
	ConfigUsed string
	Reader     string
	JSON       bool
	Verbose    bool
	Trace      bool
	Secure     bool
	Pair       bool
	SMRoots    string
	InsecureSM bool
	Extended   bool
}

// New returns an App configured for standard OS streams and default hooks.
func New() *App {
	return &App{
		In:        os.Stdin,
		Out:       os.Stdout,
		Err:       os.Stderr,
		Session:   session.New(session.Config{}),
		FetchCRL:  pki.DefaultFetchCRL,
		FetchOCSP: pki.DefaultFetchOCSP,
	}
}

// Main runs the piv CLI with args, handles SIGINT, prints errors, and returns
// the process exit code.
func Main(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	a := New()
	err := a.Execute(ctx, args)
	if err == nil {
		return clierr.ExitOK
	}
	code := clierr.ExitCode(err)
	if code != clierr.ExitInterrupted && clierr.Reason(err) != "" {
		_, _ = fmt.Fprintln(a.Err, "piv:", clierr.Reason(err))
	}
	return code
}

// Execute builds a fresh Cobra command tree for a and runs args.
func (a *App) Execute(ctx context.Context, args []string) error {
	return cobrax.Execute(ctx, a.NewRootCmd(), args, a.Err)
}

// NewRootCmd constructs a fresh Cobra command tree bound to a.
func (a *App) NewRootCmd() *cobra.Command {
	a.ConfigFile = ""
	a.ConfigUsed = ""
	a.Reader = ""
	a.JSON = false
	a.Verbose = false
	a.Trace = false
	a.Secure = false
	a.Pair = false
	a.SMRoots = ""
	a.InsecureSM = false
	a.Extended = false

	root := &cobra.Command{
		Use:           "piv",
		Short:         "use the PIV application of a smart card or security key, SP 800-73-5",
		Long:          "use the PIV application of a smart card or security key, SP 800-73-5\n\n" + gettingStarted + "\n\n" + clierr.Summary,
		Version:       version.Read().Long(),
		SilenceErrors: true,
		SilenceUsage:  true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			switch cmd.Name() {
			case cobra.ShellCompRequestCmd, cobra.ShellCompNoDescRequestCmd, "completion", "help":
				return nil
			}
			if p := cmd.Parent(); p != nil && p.Name() == "completion" {
				return nil
			}
			return a.loadConfig(cmd)
		},
	}
	root.SetIn(a.In)
	root.SetOut(a.Out)
	root.SetErr(a.Err)
	root.SetVersionTemplate("{{.Name}} version {{.Version}}\n")

	pf := root.PersistentFlags()
	pf.StringVar(&a.ConfigFile, "config", "", "path to YAML, TOML, or JSON config file (default: ~/.config/piv/config.*; env PIV_CONFIG)")
	pf.StringVarP(&a.Reader, "reader", "r", "", "the reader whose card to use: its NAME, a part of it, or its number in piv readers (env PIV_READER)")
	pf.BoolVar(&a.JSON, "json", false, "write what the command reports as JSON")
	pf.BoolVar(&a.Verbose, "verbose", false, "show every detail of what a command breaks down, such as each FASC-N field")
	pf.BoolVar(&a.Trace, "trace", false, "write each command sent to the card, and its answer, to standard error; secrets left out")
	pf.BoolVarP(&a.Secure, "secure", "s", false, "speak to the card under secure messaging: encrypted and MACed, SP 800-73-5 part 2 §4 (env PIV_SECURE)")
	pf.BoolVar(&a.Pair, "pair", false, "contactless: secure messaging and the pairing code (PIV_PAIRING_CODE), to use the PIN and keys")
	pf.StringVar(&a.SMRoots, "sm-roots", "", "trust anchors (PEM) for verifying the card's secure messaging signer with --secure / --pair (env PIV_SM_ROOTS)")
	pf.BoolVar(&a.InsecureSM, "insecure-sm", false, "skip verifying the card's secure messaging signer (vulnerable to NFC MITM)")
	pf.BoolVar(&a.Extended, "extended", false, "send long commands as extended APDUs, where the card and reader take them (env PIV_EXTENDED)")

	_ = root.MarkPersistentFlagFilename("config", "yaml", "yml", "toml", "json")
	_ = root.RegisterFlagCompletionFunc("reader", cobrax.CompleteReaders(readerNames))
	_ = root.MarkPersistentFlagFilename("sm-roots", "pem", "crt", "cer")

	root.AddCommand(
		a.readersCmd(),
		a.infoCmd(),
		a.accessCmd(),
		a.keysCmd(),
		a.certificatesCmd(),
		a.objectsCmd(),
		a.biometricsCmd(),
		a.checkCmd(),
		a.configCmd(),
	)

	configureCommands(root)
	return root
}

func (a *App) syncSession() {
	a.Session.Config = session.Config{
		Reader:     a.Reader,
		Secure:     a.Secure,
		Pair:       a.Pair,
		SMRoots:    a.SMRoots,
		InsecureSM: a.InsecureSM,
		Extended:   a.Extended,
		Trace:      a.Trace,
		ErrWriter:  a.Err,
	}
}

// Report writes v as indented JSON when --json is set, otherwise invokes text.
func (a *App) Report(v any, text func(io.Writer) error) error {
	if !a.JSON {
		return text(a.Out)
	}
	enc := json.NewEncoder(a.Out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// Output writes b to outPath (0600) if non-empty, or else to a.Out.
func (a *App) Output(outPath string, b []byte) error {
	return termio.Output(a.Out, outPath, b)
}

// OutputBinary writes binary bytes, refusing to dump raw bytes to a terminal.
func (a *App) OutputBinary(outPath string, b []byte) error {
	return termio.OutputBinary(a.Out, a.Session.IsTerminal, outPath, b)
}

// OutputEncoded writes der as PEM or, when asDER is true, raw binary DER.
func (a *App) OutputEncoded(outPath string, asDER bool, pemType string, der []byte) error {
	return termio.OutputEncoded(a.Out, a.Session.IsTerminal, outPath, asDER, pemType, der)
}

// Input reads bytes from path, or from a.In when path is "" or "-".
func (a *App) Input(cmd *cobra.Command, path string) ([]byte, error) {
	return termio.Input(a.In, cmd.CommandPath(), path)
}
