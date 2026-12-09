package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/pcsc"
	"github.com/urfave/cli/v3"
	"golang.org/x/term"

	"github.com/smartcard-go/piv"
)

// The exit codes a script can tell failures apart by.
const (
	exitFailure      = 1
	exitUsage        = 2
	exitWrongSecret  = 3 // a wrong PIN, PUK or administration key
	exitBlocked      = 4
	exitNoCard       = 5 // no reader, no card, or no PIV application
	exitEmpty        = 6 // the object or slot is empty
	exitNotVerified  = 7 // a signature or an authentication that does not hold
	exitInterrupted  = 130
	exitCodesSummary = "Exit codes: 0 done, 1 failed, 2 usage, 3 a wrong PIN, PUK or administration key, " +
		"4 blocked, 5 no card or no PIV application, 6 an empty object or slot, 7 a signature or authentication that does not hold."
)

// The causes the command adds to the SDK's, for the exit codes.
var (
	errUsage       = errors.New("usage")
	errNoCard      = errors.New("no card")
	errWrongSecret = errors.New("wrong secret")
)

// reason is err's message without the "piv: " every error of the library's
// begins with, for a message of the command's own.
func reason(err error) string { return strings.TrimPrefix(err.Error(), "piv: ") }

// nameWithoutCode is what a slot's or a reference's String says of it,
// without its key reference in hex: "PIV authentication" of "9A (PIV
// authentication)", "application PIN" of "application PIN (80)".
func nameWithoutCode(v fmt.Stringer) string {
	s := v.String()
	open := strings.LastIndex(s, " (")
	if open < 0 || !strings.HasSuffix(s, ")") {
		return s
	}
	outer, inner := s[:open], s[open+2:len(s)-1]
	if _, err := hex.DecodeString(outer); err == nil { // a slot: its reference, then its name
		return inner
	}
	return outer
}

// usage is a mistake in how the command was called.
func usage(format string, args ...any) error {
	return explained{msg: fmt.Sprintf(format, args...), err: errUsage}
}

// explained is an error said in the command's words, keeping its cause for
// errors.Is.
type explained struct {
	msg string
	err error
}

func (e explained) Error() string { return e.msg }
func (e explained) Unwrap() error { return e.err }

// exitCode is the exit code for err.
func exitCode(err error) int {
	switch {
	case errors.Is(err, context.Canceled):
		return exitInterrupted
	case errors.Is(err, errUsage):
		return exitUsage
	case blocked(err):
		return exitBlocked
	case errors.Is(err, piv.ErrVerificationFailed), errors.Is(err, errWrongSecret):
		return exitWrongSecret
	case errors.Is(err, errNoCard), errors.Is(err, pcsc.ErrNoSmartcard), errors.Is(err, pcsc.ErrNoReadersAvailable):
		return exitNoCard
	case errors.Is(err, piv.ErrNotFound), errors.Is(err, piv.ErrEmpty):
		return exitEmpty
	case errors.Is(err, piv.ErrSignature), errors.Is(err, cms.ErrVerification), errors.Is(err, piv.ErrAdministratorNotAuthenticated),
		errors.Is(err, errRevoked), errors.Is(err, piv.ErrSecureMessaging):
		return exitNotVerified
	}
	return exitFailure
}

// blocked reports whether err is a blocked PIN or PUK, or a wrong one that
// used the last try.
func blocked(err error) bool {
	r, _ := piv.VerificationStatusOf(err)
	return r.Blocked
}

// withCard connects to the card in r and runs fn on its PIV application, in
// one transaction, so that no other application changes the card meanwhile.
// With --trace, each command and answer is written to standard error.
func withCard[T any](ctx context.Context, cmd *cli.Command, r pcsc.Reader, fn func(*piv.Card) (T, error)) (T, error) {
	var zero T
	conn, err := r.Connect(ctx)
	if err != nil {
		return zero, explained{msg: fmt.Sprintf("%s: %s", r, explain(err)), err: err}
	}
	t := transport{conn: conn}
	if cmd.Root().Bool("trace") {
		w := cmd.Root().ErrWriter
		t.wrap = func(tx piv.Transmitter) piv.Transmitter { return &tracer{t: tx, w: w} }
	}
	var opts []piv.Option
	if cmd.Root().Bool("extended") {
		opts = append(opts, piv.WithChannel(piv.WithExtendedLength()))
	}
	ran := false
	v, err := piv.Do(ctx, t, func(card *piv.Card) (T, error) {
		ran = true
		card, err := secure(ctx, cmd, card)
		if err != nil {
			return zero, err
		}
		return fn(card)
	}, opts...)
	if err != nil && !ran && errors.Is(err, piv.ErrNotFound) { // the card has no PIV application
		err = explained{msg: fmt.Sprintf("%s: no PIV application", r), err: errNoCard}
	}
	return v, errors.Join(err, conn.Close())
}

// transport is a reader's card as a piv.Transport: each Transact a
// transaction of conn's, its transmitter wrapped, to trace it, where wrap is
// set.
type transport struct {
	conn *pcsc.Conn
	wrap func(piv.Transmitter) piv.Transmitter
}

func (t transport) Transact(ctx context.Context, fn func(piv.Transmitter) error) error {
	_, err := t.conn.Do(ctx, func(tx *pcsc.Tx) (struct{}, error) {
		var tr piv.Transmitter = tx
		if t.wrap != nil {
			tr = t.wrap(tr)
		}
		return struct{}{}, fn(tr)
	})
	return err
}

// onCard runs fn on the PIV application of the reader the command picks, in
// one transaction.
func onCard(ctx context.Context, cmd *cli.Command, fn func(*piv.Card) error) error {
	r, err := pickReader(ctx, cmd)
	if err != nil {
		return err
	}
	_, err = withCard(ctx, cmd, r, func(c *piv.Card) (struct{}, error) { return struct{}{}, fn(c) })
	return err
}

// pickReader is the reader --reader names: by its whole name, the number
// list gives it, or a part of its name no other reader's has. Without
// --reader, it is the first whose card has a PIV application.
func pickReader(ctx context.Context, cmd *cli.Command) (pcsc.Reader, error) {
	readers, err := pcsc.Readers()
	if errors.Is(err, pcsc.ErrNoReadersAvailable) {
		return "", explained{msg: "no readers attached", err: err}
	}
	if err != nil {
		return "", err
	}
	name := cmd.String("reader")
	if name == "" {
		for _, r := range readers {
			if cmd.Root().Bool("trace") {
				_, _ = fmt.Fprintf(cmd.Root().ErrWriter, "# looking for a PIV application in %s\n", r)
			}
			if _, err := withCard(ctx, cmd, r, func(*piv.Card) (struct{}, error) { return struct{}{}, nil }); err == nil {
				return r, nil
			}
		}
		return "", explained{msg: "no reader holds a card with a PIV application", err: errNoCard}
	}
	for _, r := range readers {
		if string(r) == name {
			return r, nil
		}
	}
	if i, err := strconv.Atoi(name); err == nil {
		if i < 0 || i >= len(readers) {
			return "", usage("no reader %d: piv list numbers them 0 to %d", i, len(readers)-1)
		}
		return readers[i], nil
	}
	var matches []pcsc.Reader
	for _, r := range readers {
		if strings.Contains(strings.ToLower(string(r)), strings.ToLower(name)) {
			matches = append(matches, r)
		}
	}
	switch len(matches) {
	case 0:
		return "", usage("no reader's name holds %q", name)
	case 1:
		return matches[0], nil
	}
	names := make([]string, len(matches))
	for i, r := range matches {
		names[i] = string(r)
	}
	return "", usage("%q names more than one reader: %s", name, strings.Join(names, ", "))
}

// explain says what went wrong in a reader in words, where the error has a
// common cause.
func explain(err error) string {
	switch {
	case errors.Is(err, pcsc.ErrNoSmartcard):
		return "no card"
	case errors.Is(err, errNoCard), errors.Is(err, piv.ErrNotFound):
		return "no PIV application"
	case errors.Is(err, pcsc.ErrSharingViolation):
		return "another application holds the card exclusively"
	case errors.Is(err, pcsc.ErrUnresponsiveCard):
		return "a card is in the reader but does not answer"
	}
	return err.Error()
}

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

// outputBinary writes b, bytes such as a signature or plaintext, as output
// does; but not to a terminal, where it would garble the screen and stay in
// its scrollback.
func outputBinary(cmd *cli.Command, b []byte) error {
	if cmd.String("out") == "" && isTerminal(cmd.Root().Writer) {
		return usage("the output is binary: give --out FILE, or redirect it")
	}
	return output(cmd, b)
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

// askConfirm asks question on the terminal, and reports a yes. It is a
// variable so that the tests can answer.
var askConfirm = func(cmd *cli.Command, question string) bool {
	if f, ok := cmd.Root().Reader.(*os.File); !ok || !term.IsTerminal(int(f.Fd())) {
		return false
	}
	_, _ = fmt.Fprintf(cmd.Root().ErrWriter, "%s [y/N] ", question)
	line, _ := bufio.NewReader(cmd.Root().Reader).ReadString('\n')
	return strings.EqualFold(strings.TrimSpace(line), "y") || strings.EqualFold(strings.TrimSpace(line), "yes")
}

// tracer writes each command it transmits, and the answer, to w, with what
// is secret left out: PINs, the PUK, the administration key's exchange, and
// what a key decrypts or agrees.
type tracer struct {
	t      iso7816.Transmitter
	w      io.Writer
	secret bool // the last command's answer is secret, as are its GET RESPONSEs
}

func (tr *tracer) Transmit(ctx context.Context, command []byte) ([]byte, error) {
	c, err := iso7816.ParseCommand(command)
	if err == nil {
		hideCommand, hideAnswer := secrets(c)
		if c.INS != piv.INSGetResponse {
			tr.secret = hideAnswer
		}
		data := traceData(c.Data, hideCommand)
		_, _ = fmt.Fprintf(tr.w, "> %02X %02X %02X %02X%s\n", c.CLA, c.INS, c.P1, c.P2, data)
	}
	answer, err := tr.t.Transmit(ctx, command)
	if err != nil {
		_, _ = fmt.Fprintf(tr.w, "< %v\n", err)
		return answer, err
	}
	if n := len(answer); n >= 2 {
		s := iso7816.Status(uint16(answer[n-2])<<8 | uint16(answer[n-1]))
		_, _ = fmt.Fprintf(tr.w, "<%s %04X (%s)\n", traceData(answer[:n-2], tr.secret), uint16(s), describeStatusWord(s))
	}
	return answer, nil
}

// traceData is data as a trace shows it: in hex, after a space, or how long
// it is where it is secret.
func traceData(data []byte, secret bool) string {
	switch {
	case len(data) == 0:
		return ""
	case secret:
		return fmt.Sprintf(" (%d bytes, secret)", len(data))
	}
	return " " + strings.ToUpper(hex.EncodeToString(data))
}

// describeStatusWord says what a status word means, without the word itself.
func describeStatusWord(s iso7816.Status) string {
	if n, ok := s.MoreData(); ok {
		return fmt.Sprintf("%d more bytes", n)
	}
	return strings.TrimSuffix(s.Error(), fmt.Sprintf(" (%04X)", uint16(s)))
}

// secrets reports whether c's data, and its answer, are secret.
func secrets(c iso7816.Command) (command, answer bool) {
	switch c.INS {
	case piv.INSVerify, piv.INSChangeReference, piv.INSResetRetryCounter:
		return true, false
	case piv.INSGeneralAuthenticate:
		switch s := piv.Slot(c.P2); {
		case s == piv.SlotAdministration:
			return true, true
		case s.KeyEstablishment():
			return false, true // a decrypted key or agreed secret
		}
	}
	return false, false
}
