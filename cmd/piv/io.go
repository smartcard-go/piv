package main

import (
	"bufio"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/urfave/cli/v3"
	"golang.org/x/term"
)

// verbose reports whether the command shows the details of what it breaks
// down, with --verbose.
func verbose(cmd *cli.Command) bool { return cmd.Root().Bool("verbose") }

// asJSON reports whether the command writes JSON, with --json.
func asJSON(cmd *cli.Command) bool { return cmd.Root().Bool("json") }

// report writes v as JSON with --json, and else as text writes it.
func report(cmd *cli.Command, v any, text func(io.Writer) error) error {
	if !asJSON(cmd) {
		return text(cmd.Root().Writer)
	}
	enc := json.NewEncoder(cmd.Root().Writer)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// isTerminal reports whether w is a terminal. It is a variable so that the
// tests can say it is.
var isTerminal = func(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// output writes b, text such as PEM, to --out, readable by its owner alone,
// or else to standard output.
func output(cmd *cli.Command, b []byte) error {
	if path := cmd.String("out"); path != "" {
		return os.WriteFile(path, b, 0o600)
	}
	_, err := cmd.Root().Writer.Write(b)
	return err
}

// derFlag has a command write DER rather than PEM.
func derFlag() cli.Flag {
	return &cli.BoolFlag{Name: "der", Usage: "write DER, binary, rather than PEM"}
}

// outputEncoded writes der as PEM of the type pemType or, with --der, as it
// is: binary, so to --out or a redirect, not a terminal.
func outputEncoded(cmd *cli.Command, pemType string, der []byte) error {
	if cmd.Bool("der") {
		return outputBinary(cmd, der)
	}
	return output(cmd, pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: der}))
}

// outputBinary writes b, bytes such as a signature or plaintext, as output
// does; but not to a terminal, where it would garble the screen and stay in
// its scrollback.
func outputBinary(cmd *cli.Command, b []byte) error {
	if cmd.String("out") == "" && isTerminal(cmd.Root().Writer) {
		return usage("the output is binary: give --out FILE, or redirect it")
	}
	return output(cmd, b)
}

// input is the FILE argument's content, or standard input's where there is
// none or it is -: but not a terminal's, where no one would know piv waits.
func input(cmd *cli.Command) ([]byte, error) {
	path := cmd.StringArg("file")
	if path != "" && path != "-" {
		return os.ReadFile(path)
	}
	if path == "" && isTerminalReader(cmd.Root().Reader) {
		return nil, usage("give a FILE, - for standard input, or pipe it in; see %s --help", cmd.FullName())
	}
	return io.ReadAll(cmd.Root().Reader)
}

// isTerminalReader reports whether r is a terminal.
func isTerminalReader(r io.Reader) bool {
	f, ok := r.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// forceFlag() lets a command replace what it would otherwise ask about.
func forceFlag() cli.Flag {
	return &cli.BoolFlag{Name: "force", Usage: "replace what is there without asking"}
}

// confirm asks whether to go on with what cannot be undone: yes with --force,
// the answer on a terminal, and no otherwise.
func confirm(cmd *cli.Command, question string) error {
	if cmd.Bool("force") {
		return nil
	}
	if !askConfirm(cmd, question) {
		return usage("%s; give --force to go on", strings.TrimSuffix(question, "?"))
	}
	return nil
}

// askConfirm asks question on the controlling terminal, whatever standard
// input is, and reports a yes. It is a variable so that the tests can
// answer.
var askConfirm = func(_ *cli.Command, question string) bool {
	in, out, err := openTerminal()
	if err != nil {
		return false
	}
	defer closeTerminal(in, out)
	if !term.IsTerminal(int(in.Fd())) {
		return false
	}
	_, _ = fmt.Fprintf(out, "%s [y/N] ", question)
	line, _ := bufio.NewReader(in).ReadString('\n')
	return strings.EqualFold(strings.TrimSpace(line), "y") || strings.EqualFold(strings.TrimSpace(line), "yes")
}
