// Package cli implements the piv command-line interface using Cobra and pflag.
// Every command is wired onto an *App instance with no package-level mutable
// state so tests run cleanly in isolation.
package cli

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"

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

var errHelpShown = clierr.Usage("")

// Execute builds a fresh Cobra command tree for a and runs args.
func (a *App) Execute(ctx context.Context, args []string) error {
	root := a.NewRootCmd()
	root.SetArgs(args)
	cmd, err := root.ExecuteContextC(ctx)
	if err == nil {
		return nil
	}
	if cmd == nil {
		cmd = root
	}
	if isMissingArgsError(err) {
		cmd.SetOut(a.Err)
		_ = cmd.Help()
		return errHelpShown
	}
	return normalizeCobraError(cmd, err)
}

func isMissingArgsError(err error) bool {
	msg := err.Error()
	return (strings.HasPrefix(msg, "accepts ") && strings.HasSuffix(msg, "received 0")) ||
		(strings.HasPrefix(msg, "requires at least ") && strings.HasSuffix(msg, "only received 0"))
}

// NewRootCmd constructs a fresh Cobra command tree bound to a.
func (a *App) NewRootCmd() *cobra.Command {
	a.Reader = os.Getenv("PIV_READER")
	a.Secure = envBool("PIV_SECURE")
	a.SMRoots = os.Getenv("PIV_SM_ROOTS")
	a.Extended = envBool("PIV_EXTENDED")
	a.JSON = false
	a.Verbose = false
	a.Trace = false
	a.Pair = false
	a.InsecureSM = false

	root := &cobra.Command{
		Use:           "piv",
		Short:         "use the PIV application of a smart card or security key, SP 800-73-5",
		Long:          "use the PIV application of a smart card or security key, SP 800-73-5\n\n" + gettingStarted + "\n\n" + clierr.Summary,
		Version:       version.Read().Long(),
		SilenceErrors: true,
		SilenceUsage:  true,
		PersistentPreRun: func(*cobra.Command, []string) {
			a.syncSession()
		},
	}
	root.SetIn(a.In)
	root.SetOut(a.Out)
	root.SetErr(a.Err)
	root.SetVersionTemplate("{{.Name}} version {{.Version}}\n")

	pf := root.PersistentFlags()
	pf.StringVarP(&a.Reader, "reader", "r", a.Reader, "the reader whose card to use: its NAME, a part of it, or its number in piv readers (env PIV_READER)")
	pf.BoolVar(&a.JSON, "json", false, "write what the command reports as JSON")
	pf.BoolVar(&a.Verbose, "verbose", false, "show every detail of what a command breaks down, such as each FASC-N field")
	pf.BoolVar(&a.Trace, "trace", false, "write each command sent to the card, and its answer, to standard error; secrets left out")
	pf.BoolVarP(&a.Secure, "secure", "s", a.Secure, "speak to the card under secure messaging: encrypted and MACed, SP 800-73-5 part 2 §4 (env PIV_SECURE)")
	pf.BoolVar(&a.Pair, "pair", false, "contactless: secure messaging and the pairing code (PIV_PAIRING_CODE), to use the PIN and keys")
	pf.StringVar(&a.SMRoots, "sm-roots", a.SMRoots, "trust anchors (PEM) for verifying the card's secure messaging signer with --secure / --pair (env PIV_SM_ROOTS)")
	pf.BoolVar(&a.InsecureSM, "insecure-sm", false, "skip verifying the card's secure messaging signer (vulnerable to NFC MITM)")
	pf.BoolVar(&a.Extended, "extended", a.Extended, "send long commands as extended APDUs, where the card and reader take them (env PIV_EXTENDED)")

	_ = root.RegisterFlagCompletionFunc("reader", completeReaders)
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
	)

	attachExamplesAndFlagErrors(root)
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

func envBool(name string) bool {
	v, ok := os.LookupEnv(name)
	if !ok || v == "" {
		return false
	}
	b, err := strconv.ParseBool(v)
	return err == nil && b
}

var cobraRequiredFlag = regexp.MustCompile(`^required flag\(s\) "([^"]+)" not set$`)

func normalizeCobraError(cmd *cobra.Command, err error) error {
	if clierr.ExitCode(err) == clierr.ExitUsage {
		return err
	}
	msg := err.Error()
	if m := cobraRequiredFlag.FindStringSubmatch(msg); m != nil {
		names := strings.ReplaceAll(m[1], `"`, "")
		return clierr.Usage("--%s is needed", strings.ReplaceAll(names, ", ", " and --"))
	}
	if strings.HasPrefix(msg, "unknown command ") ||
		strings.HasPrefix(msg, "unknown flag: ") ||
		strings.HasPrefix(msg, "unknown shorthand flag: ") ||
		strings.HasPrefix(msg, "flag needs an argument: ") ||
		strings.HasPrefix(msg, "invalid argument ") ||
		strings.HasPrefix(msg, "accepts ") ||
		strings.HasPrefix(msg, "requires ") ||
		strings.HasPrefix(msg, "unknown help topic ") {
		return clierr.Usage("%s; see %s --help", msg, cmd.CommandPath())
	}
	return err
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
	if outPath != "" {
		return os.WriteFile(outPath, b, 0o600)
	}
	_, err := a.Out.Write(b)
	return err
}

// OutputBinary writes binary bytes, refusing to dump raw bytes to a terminal.
func (a *App) OutputBinary(outPath string, b []byte) error {
	if outPath == "" && a.Session.IsTerminal(a.Out) {
		return clierr.Usage("the output is binary: give --out FILE, or redirect it")
	}
	return a.Output(outPath, b)
}

// OutputEncoded writes der as PEM or, when asDER is true, raw binary DER.
func (a *App) OutputEncoded(outPath string, asDER bool, pemType string, der []byte) error {
	if asDER {
		return a.OutputBinary(outPath, der)
	}
	return a.Output(outPath, pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: der}))
}

// Input reads bytes from path, or from a.In when path is "" or "-".
func (a *App) Input(cmd *cobra.Command, path string) ([]byte, error) {
	if path != "" && path != "-" {
		return os.ReadFile(path)
	}
	if path == "" && session.IsTerminalReader(a.In) {
		return nil, clierr.Usage("give a FILE, - for standard input, or pipe it in; see %s --help", cmd.CommandPath())
	}
	return io.ReadAll(a.In)
}
