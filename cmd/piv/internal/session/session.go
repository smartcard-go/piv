// Package session manages PC/SC reader selection, card transactions, APDU
// tracing, NFC cleartext warnings, secret/confirmation prompts, secure
// messaging, and administrator authentication. It has no CLI framework
// dependencies.
package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/smartcard-go/pcsc"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/cmd/piv/internal/clierr"
	"github.com/smartcard-go/piv/cmd/piv/internal/render"
)

// Config holds the per-invocation card connection flags.
type Config struct {
	Reader     string
	Secure     bool
	Pair       bool
	SMRoots    string
	InsecureSM bool
	Extended   bool
	Trace      bool
	ErrWriter  io.Writer
}

// Session holds connection configuration, injectable terminal hooks, and
// per-connection NFC warning state.
type Session struct {
	Config     Config
	AskSecret  func(prompt string) ([]byte, error)
	AskConfirm func(question string) bool
	IsTerminal func(w io.Writer) bool
	Cleartext  CleartextState
}

// New returns a Session with default terminal hooks.
func New(cfg Config) *Session {
	return &Session{
		Config:     cfg,
		AskSecret:  DefaultAskSecret,
		AskConfirm: DefaultAskConfirm,
		IsTerminal: DefaultIsTerminal,
	}
}

// WithCard connects to r, runs fn on its PIV application in a single
// transaction, and resets the card when the transaction ends and on close so
// verified PINs and admin sessions do not linger after the command exits.
func WithCard[T any](ctx context.Context, s *Session, r pcsc.Reader, fn func(*piv.Card) (T, error)) (T, error) {
	var zero T
	conn, err := r.Connect(ctx, pcsc.WithEndDisposition(pcsc.Reset), pcsc.WithCloseDisposition(pcsc.Reset))
	if err != nil {
		return zero, clierr.Explain(fmt.Sprintf("%s: %s", r, ExplainReaderError(err)), err)
	}
	s.Cleartext = CleartextState{}
	t := transport{conn: conn, cleartext: &s.Cleartext}
	if !s.Config.Secure && !s.Config.Pair {
		t.warn = s.Config.ErrWriter
	}
	if s.Config.Trace {
		w := s.Config.ErrWriter
		t.wrap = func(tx piv.Transmitter) piv.Transmitter { return &tracer{t: tx, w: w} }
	}
	var opts []piv.Option
	if s.Config.Extended {
		opts = append(opts, piv.WithChannel(piv.WithExtendedLength()))
	}
	ran := false
	v, err := piv.Do(ctx, t, func(card *piv.Card) (T, error) {
		ran = true
		card, err := s.secure(ctx, card)
		if err != nil {
			return zero, err
		}
		return fn(card)
	}, opts...)
	if err != nil && !ran && errors.Is(err, piv.ErrNotFound) {
		err = clierr.Explain(fmt.Sprintf("%s: no PIV application", r), clierr.ErrNoCard)
	}
	return v, errors.Join(err, conn.Close())
}

type transport struct {
	conn      *pcsc.Conn
	wrap      func(piv.Transmitter) piv.Transmitter
	warn      io.Writer
	cleartext *CleartextState
}

func (t transport) Transact(ctx context.Context, fn func(piv.Transmitter) error) error {
	return t.conn.Transact(ctx, func(tx *pcsc.Tx) error {
		var tr piv.Transmitter = tx
		if t.wrap != nil {
			tr = t.wrap(tr)
		}
		if t.warn != nil {
			if st, err := tx.Status(); err == nil && Contactless(st.ATR.Bytes()) {
				t.cleartext.w = t.warn
				tr = cleartextWarner{t: tr, state: t.cleartext}
			}
		}
		return fn(tr)
	})
}

// OnCard selects the configured reader and runs fn inside a single card transaction.
func (s *Session) OnCard(ctx context.Context, fn func(*piv.Card) error) error {
	r, err := s.PickReader(ctx)
	if err != nil {
		return err
	}
	_, err = WithCard(ctx, s, r, func(c *piv.Card) (struct{}, error) { return struct{}{}, fn(c) })
	return err
}

// PickReader chooses the PC/SC reader named by Config.Reader (exact name, index,
// or unique case-insensitive substring), or the single reader holding a PIV card.
func (s *Session) PickReader(ctx context.Context) (pcsc.Reader, error) {
	readers, err := pcsc.Readers()
	if errors.Is(err, pcsc.ErrNoReadersAvailable) {
		return "", clierr.Explain("no readers attached", err)
	}
	if err != nil {
		return "", err
	}
	name := s.Config.Reader
	if name == "" {
		return s.onlyPIVReader(ctx, readers)
	}
	for _, r := range readers {
		if string(r) == name {
			return r, nil
		}
	}
	if i, err := strconv.Atoi(name); err == nil {
		if i < 0 || i >= len(readers) {
			return "", clierr.Usage("no reader %d: piv readers numbers them 0 to %d", i, len(readers)-1)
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
		return "", clierr.Usage("no reader's name holds %q", name)
	case 1:
		return matches[0], nil
	}
	names := make([]string, len(matches))
	for i, r := range matches {
		names[i] = string(r)
	}
	return "", clierr.Usage("%q names more than one reader: %s", name, strings.Join(names, ", "))
}

// ReaderStatuses probes each reader for a PIV application.
func (s *Session) ReaderStatuses(ctx context.Context, readers []pcsc.Reader) []render.ReaderJSON {
	rows := make([]render.ReaderJSON, 0, len(readers))
	for i, r := range readers {
		if s.Config.Trace && s.Config.ErrWriter != nil {
			_, _ = fmt.Fprintf(s.Config.ErrWriter, "# looking for a PIV application in %s\n", r)
		}
		app, err := WithCard(ctx, s, r, func(c *piv.Card) (piv.Application, error) { return c.Application(), nil })
		row := render.ReaderJSON{Index: i, Reader: string(r), PIV: app.Version.String()}
		if err != nil {
			row.PIV, row.Status = "", ExplainReaderError(err)
		}
		rows = append(rows, row)
	}
	return rows
}

func (s *Session) onlyPIVReader(ctx context.Context, readers []pcsc.Reader) (pcsc.Reader, error) {
	rows := s.ReaderStatuses(ctx, readers)
	var withPIV []render.ReaderJSON
	for _, r := range rows {
		if r.PIV != "" {
			withPIV = append(withPIV, r)
		}
	}
	switch len(withPIV) {
	case 0:
		return "", clierr.Explain("no reader holds a card with a PIV application", clierr.ErrNoCard)
	case 1:
		return pcsc.Reader(withPIV[0].Reader), nil
	}
	var list strings.Builder
	_ = render.WriteReaders(&list, rows)
	return "", clierr.Usage("%d readers hold a PIV card; choose one with --reader, by its number or name:\n  %s",
		len(withPIV), strings.ReplaceAll(strings.TrimSuffix(list.String(), "\n"), "\n", "\n  "))
}

// ExplainReaderError translates common PC/SC and PIV selection errors into plain text.
func ExplainReaderError(err error) string {
	switch {
	case errors.Is(err, pcsc.ErrNoSmartcard):
		return "no card"
	case errors.Is(err, clierr.ErrNoCard), errors.Is(err, piv.ErrNotFound):
		return "no PIV application"
	case errors.Is(err, pcsc.ErrSharingViolation):
		return "another application holds the card exclusively"
	case errors.Is(err, pcsc.ErrUnresponsiveCard):
		return "a card is in the reader but does not answer"
	}
	return err.Error()
}

// Confirm asks the user before a destructive action unless force is set.
func (s *Session) Confirm(force bool, question string) error {
	if force {
		return nil
	}
	if !s.AskConfirm(question) {
		return clierr.Usage("%s; give --force to go on", strings.TrimSuffix(question, "?"))
	}
	return nil
}

// ConfirmReplace asks for confirmation if slot currently holds a certificate.
func (s *Session) ConfirmReplace(ctx context.Context, c *piv.Card, slot piv.Slot, force bool, what string) error {
	cert, err := c.Certificate(ctx, slot)
	switch {
	case errors.Is(err, piv.ErrNotFound):
		return nil
	case err != nil:
		return err
	}
	return s.Confirm(force, fmt.Sprintf("slot %v holds a certificate for %s: %s?", slot, cert.Subject, what))
}
