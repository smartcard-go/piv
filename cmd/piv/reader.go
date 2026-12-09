package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/smartcard-go/pcsc"
	"github.com/urfave/cli/v3"

	"github.com/smartcard-go/piv"
)

// withCard connects to the card in r and runs fn on its PIV application, in
// one transaction, so that no other application changes the card meanwhile.
// With --trace, each command and answer is written to standard error.
//
// The card is reset when the connection closes, as ykman unpowers it: a PIN
// verified, or the administrator authenticated, ends with the command,
// rather than stay so for whichever program uses the card next. A program
// using the card meanwhile, such as a browser through PKCS #11, selects it
// again, and asks for its PIN again.
func withCard[T any](ctx context.Context, cmd *cli.Command, r pcsc.Reader, fn func(*piv.Card) (T, error)) (T, error) {
	var zero T
	conn, err := r.Connect(ctx, pcsc.WithCloseDisposition(pcsc.Reset))
	if err != nil {
		return zero, explained{msg: fmt.Sprintf("%s: %s", r, explain(err)), err: err}
	}
	cleartext.w, cleartext.warned = nil, false // this connection's, once it is found contactless
	t := transport{conn: conn}
	if !cmd.Root().Bool("secure") && !cmd.Root().Bool("pair") {
		t.warn = cmd.Root().ErrWriter
	}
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
// set, and, where the card is contactless, to warn on warn before a secret
// goes to it in the clear; warn is nil where secure messaging protects it.
type transport struct {
	conn *pcsc.Conn
	wrap func(piv.Transmitter) piv.Transmitter
	warn io.Writer
}

func (t transport) Transact(ctx context.Context, fn func(piv.Transmitter) error) error {
	_, err := t.conn.Do(ctx, func(tx *pcsc.Tx) (struct{}, error) {
		var tr piv.Transmitter = tx
		if t.wrap != nil {
			tr = t.wrap(tr)
		}
		if t.warn != nil {
			if st, err := tx.Status(); err == nil && contactless(st.ATR.Bytes()) {
				cleartext.w = t.warn
				tr = cleartextWarner{t: tr}
			}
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
// piv readers gives it, or a part of its name no other reader's has.
// Without --reader, it is the one reader whose card has a PIV application;
// where several have, which is meant is not guessed, and the user is asked
// to choose.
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
		return onlyPIVReader(ctx, cmd, readers)
	}
	for _, r := range readers {
		if string(r) == name {
			return r, nil
		}
	}
	if i, err := strconv.Atoi(name); err == nil {
		if i < 0 || i >= len(readers) {
			return "", usage("no reader %d: piv readers numbers them 0 to %d", i, len(readers)-1)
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

// onlyPIVReader is the one reader of readers whose card has a PIV
// application, or a usage error listing the readers, as piv readers does,
// where more than one has.
func onlyPIVReader(ctx context.Context, cmd *cli.Command, readers []pcsc.Reader) (pcsc.Reader, error) {
	rows := readerStatuses(ctx, cmd, readers)
	var withPIV []readerJSON
	for _, r := range rows {
		if r.PIV != "" {
			withPIV = append(withPIV, r)
		}
	}
	switch len(withPIV) {
	case 0:
		return "", explained{msg: "no reader holds a card with a PIV application", err: errNoCard}
	case 1:
		return pcsc.Reader(withPIV[0].Reader), nil
	}
	var list strings.Builder
	_ = writeReaders(&list, rows)
	return "", usage("%d readers hold a PIV card; choose one with --reader, by its number or name:\n  %s",
		len(withPIV), strings.ReplaceAll(strings.TrimSuffix(list.String(), "\n"), "\n", "\n  "))
}
