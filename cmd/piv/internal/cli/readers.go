package cli

import (
	"errors"
	"fmt"
	"io"

	"github.com/smartcard-go/pcsc"
	"github.com/spf13/cobra"

	"github.com/smartcard-go/piv/cmd/piv/internal/render"
)

func (a *App) readersCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "readers",
		Aliases: []string{"list"},
		Short:   "list the readers, and whether each holds a PIV card",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			readers, err := pcsc.Readers()
			if errors.Is(err, pcsc.ErrNoReadersAvailable) {
				return a.Report([]render.ReaderJSON{}, func(w io.Writer) error {
					_, err := fmt.Fprintln(w, "no readers attached")
					return err
				})
			}
			if err != nil {
				return err
			}
			rows := a.Session.ReaderStatuses(cmd.Context(), readers)
			return a.Report(rows, func(w io.Writer) error { return render.WriteReaders(w, rows) })
		},
	}
}
