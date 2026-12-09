// Command piv reads the PIV application of a smart card or security key.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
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
		_, _ = fmt.Fprintln(os.Stderr, "piv:", reason(err))
	}
	return code
}

// The categories piv's help groups its options in.
const (
	categoryCard   = "Card"
	categoryOutput = "Output"
)

func newApp() *cli.Command {
	showCommandHelp()
	app := &cli.Command{
		Name:                            "piv",
		Usage:                           "use the PIV application of a smart card or security key, SP 800-73-5",
		Version:                         version.Read().Long(),
		EnableShellCompletion:           true,
		ConfigureShellCompletionCommand: keepCompletionOrder,
		Suggest:                         true,
		Description:                     gettingStarted + "\n\n" + exitCodesSummary,
		ExitErrHandler:                  func(context.Context, *cli.Command, error) {},
		Flags: append([]cli.Flag{
			&cli.StringFlag{
				Name:     "reader",
				Aliases:  []string{"r"},
				Category: categoryCard,
				Usage:    "the reader whose card to use: its `NAME`, a part of it, or its number in piv readers",
				Sources:  cli.EnvVars("PIV_READER"),
			},
			&cli.BoolFlag{Name: "json", Category: categoryOutput, Usage: "write what the command reports as JSON"},
			&cli.BoolFlag{Name: "verbose", Category: categoryOutput, Usage: "show every detail of what a command breaks down, such as each FASC-N field"},
			&cli.BoolFlag{Name: "trace", Category: categoryOutput, Usage: "write each command sent to the card, and its answer, to standard error; secrets left out"},
		}, secureFlags()...),
		Commands: []*cli.Command{
			readersCommand(),
			infoCommand(),
			accessCommand(),
			keyCommand(),
			certCommand(),
			objectCommand(),
			bioCommand(),
			checkCommand(),
			issueCommand(),
		},
	}
	addHelp(app)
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
