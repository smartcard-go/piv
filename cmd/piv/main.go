// Command piv reads the PIV application of a smart card or security key.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"

	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv/cmd/piv/internal/version"
)

func main() { os.Exit(run()) }

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	err := newApp().Run(ctx, os.Args)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, context.Canceled):
		return 130 // interrupted: not a failure worth a message
	}
	_, _ = fmt.Fprintln(os.Stderr, "piv:", strings.TrimPrefix(err.Error(), "piv: "))
	if coder, ok := errors.AsType[cli.ExitCoder](err); ok {
		return coder.ExitCode()
	}
	return 1
}

func newApp() *cli.Command {
	return &cli.Command{
		Name:                  "piv",
		Usage:                 "use the PIV application of a smart card or security key, as SP 800-73-5 defines it",
		Version:               version.Read().Long(),
		EnableShellCompletion: true,
		Suggest:               true,
		ExitErrHandler:        func(context.Context, *cli.Command, error) {},
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:    "reader",
				Aliases: []string{"r"},
				Usage:   "use the card in this `NAME`d reader, rather than the first with a PIV application",
				Sources: cli.EnvVars("PIV_READER"),
			},
		},
		Commands: []*cli.Command{listCommand(), infoCommand(), certCommand(), pinCommand(), pukCommand(), keyCommand(), cardCommand(), objectCommand()},
	}
}
