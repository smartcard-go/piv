package main

import (
	"context"

	"github.com/urfave/cli/v3"
)

func listCommand() *cli.Command {
	return &cli.Command{
		Name:   "list",
		Usage:  "list the readers, and the PIV application in each",
		Action: list,
	}
}

func certCommand() *cli.Command {
	return &cli.Command{
		Name:        "cert",
		Usage:       "the certificate in a slot: show, get, put, delete, request and selfsign",
		Description: slotHelp,
		Commands: []*cli.Command{
			{
				Name:          "get",
				Usage:         "write the certificate in SLOT as PEM",
				ArgsUsage:     "SLOT",
				Arguments:     []cli.Argument{&cli.StringArg{Name: "slot"}},
				ShellComplete: completeArgs(slots),
				Action:        cert,
			},
			{
				Name:          "put",
				Usage:         "put the PEM or DER certificate in FILE in SLOT",
				ArgsUsage:     "SLOT FILE",
				Arguments:     []cli.Argument{&cli.StringArg{Name: "slot"}, &cli.StringArg{Name: "file"}},
				ShellComplete: completeArgs(slots, files),
				Flags: append([]cli.Flag{
					&cli.BoolFlag{Name: "compress", Usage: "compress it with gzip, for a certificate too large for the card"},
					forceFlag(),
				}, administrationFlags()...),
				Action: certPut,
			},
			{
				Name:          "delete",
				Usage:         "empty SLOT's certificate object",
				ArgsUsage:     "SLOT",
				Arguments:     []cli.Argument{&cli.StringArg{Name: "slot"}},
				ShellComplete: completeArgs(slots),
				Flags:         append([]cli.Flag{forceFlag()}, administrationFlags()...),
				Action:        certDelete,
			},
			{
				Name:          "show",
				Usage:         "break SLOT's certificate down: subject, issuer, validity, key, usages, policies, names",
				ArgsUsage:     "SLOT",
				Arguments:     []cli.Argument{&cli.StringArg{Name: "slot"}},
				ShellComplete: completeArgs(slots),
				Action: func(ctx context.Context, cmd *cli.Command) error {
					s, err := slotArg(cmd)
					if err != nil {
						return err
					}
					return showCertificateObject(ctx, cmd, s)
				},
			},
			certRequestCommand(),
			certSelfSignCommand(),
		},
	}
}
