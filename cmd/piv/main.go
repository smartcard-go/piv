// Command piv reads the PIV application of a smart card or security key.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"

	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv/cmd/piv/internal/version"
)

func main() { os.Exit(run()) }

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	if completeFlagValue(os.Args, os.Stdout) {
		return 0
	}
	err := newApp().Run(ctx, os.Args)
	if err == nil {
		return 0
	}
	code := exitCode(err)
	if code != exitInterrupted { // an interruption is not a failure worth a message
		_, _ = fmt.Fprintln(os.Stderr, "piv:", strings.TrimPrefix(err.Error(), "piv: "))
	}
	return code
}

// The categories piv's help groups its commands in. Help lists them in the
// order of their names, which is the order a newcomer wants them in.
const (
	categoryOverview     = "Card: what it holds"
	categoryCardholder   = "Cardholder: PINs and biometrics"
	categoryKeys         = "Keys and certificates"
	categoryObjects      = "Objects: the card's data"
	categoryVerification = "Trust: verifying the card"
	categoryManagement   = "Writing: administering and issuing the card"
)

func category(name string, cmds ...*cli.Command) []*cli.Command {
	for _, c := range cmds {
		c.Category = name
	}
	return cmds
}

func newApp() *cli.Command {
	showCommandHelp()
	app := &cli.Command{
		Name:                  "piv",
		Usage:                 "use the PIV application of a smart card or security key, as SP 800-73-5 defines it",
		Version:               version.Read().Long(),
		EnableShellCompletion: true,
		Suggest:               true,
		Description:           gettingStarted,
		ExitErrHandler:        func(context.Context, *cli.Command, error) {},
		OnUsageError: func(_ context.Context, _ *cli.Command, err error, _ bool) error {
			return explained{msg: err.Error(), err: errUsage}
		},
		Flags: append([]cli.Flag{
			&cli.StringFlag{
				Name:    "reader",
				Aliases: []string{"r"},
				Usage:   "use the card in this reader: its `NAME`, the number piv list gives it, or a part of its name; else the first with a PIV application",
				Sources: cli.EnvVars("PIV_READER"),
			},
			&cli.BoolFlag{Name: "json", Usage: "write what the command reports as JSON"},
			&cli.BoolFlag{Name: "trace", Usage: "write each command sent to the card, and its answer, to standard error, secrets left out"},
		}, secureFlags()...),
		Commands: slices.Concat(
			category(categoryOverview, listCommand(), infoCommand()),
			category(categoryCardholder, pinCommand(), pukCommand(), bioCommand(), occCommand()),
			category(categoryKeys, keyCommand(), certCommand()),
			category(categoryObjects, objectCommand()),
			category(categoryVerification, cardCommand()),
			category(categoryManagement, adminCommand(), issueCommand()),
		),
	}
	addExamples(app)
	return app
}

// showCommandHelp makes urfave's ShowCommandHelp show a command's help for a
// --help given after its arguments, as in piv bio export face --help: the
// arguments are not help topics, as urfave takes them to be, unless they name
// one of its commands. It changes a variable of urfave's, once.
var showCommandHelp = sync.OnceFunc(func() {
	show := cli.ShowCommandHelp
	cli.ShowCommandHelp = func(ctx context.Context, cmd *cli.Command, name string) error {
		lineage := cmd.Lineage()
		if cmd.Command(name) == nil && len(lineage) > 1 {
			return show(ctx, lineage[1], cmd.Name)
		}
		return show(ctx, cmd, name)
	}
})
