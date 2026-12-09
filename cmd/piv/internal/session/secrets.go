package session

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/smartcard-go/iso7816/tlv"
	"golang.org/x/term"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/cmd/piv/internal/clierr"
	"github.com/smartcard-go/piv/cmd/piv/internal/render"
)

// DefaultAskSecret prompts on the controlling terminal without echo.
func DefaultAskSecret(prompt string) ([]byte, error) {
	in, out, err := openTerminal()
	if err != nil {
		return nil, clierr.ErrNoTerminal
	}
	defer closeTerminal(in, out)
	if !term.IsTerminal(int(in.Fd())) {
		return nil, clierr.ErrNoTerminal
	}
	_, _ = fmt.Fprint(out, prompt)
	b, err := term.ReadPassword(int(in.Fd()))
	_, _ = fmt.Fprintln(out)
	return b, err
}

// DefaultAskConfirm asks a yes/no question on the controlling terminal.
func DefaultAskConfirm(question string) bool {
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

// DefaultIsTerminal reports whether w is connected to a terminal.
func DefaultIsTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// IsTerminalReader reports whether r is connected to a terminal.
func IsTerminalReader(r io.Reader) bool {
	f, ok := r.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

func closeTerminal(in, out *os.File) {
	_ = in.Close()
	if out != in {
		_ = out.Close()
	}
}

func cleartextLabel(env string) string {
	switch env {
	case "PIV_PIN", "PIV_NEW_PIN":
		return "the PIN"
	case "PIV_PUK", "PIV_NEW_PUK":
		return "the PUK"
	default:
		return ""
	}
}

// Secret reads a secret from env or prompts on the terminal. The caller clears it.
func (s *Session) Secret(env, prompt string) ([]byte, error) {
	if v, ok := os.LookupEnv(env); ok {
		return []byte(v), nil
	}
	s.Cleartext.Warn(cleartextLabel(env))
	b, err := s.AskSecret(prompt)
	switch {
	case errors.Is(err, clierr.ErrNoTerminal):
		what := strings.TrimSuffix(prompt, ": ")
		return nil, clierr.Explain(fmt.Sprintf("%s: no terminal to ask on; set %s", what, env), err)
	case err != nil:
		return nil, fmt.Errorf("%s%w", prompt, err)
	}
	return b, nil
}

// NewSecret reads a new secret from env or prompts twice on the terminal.
func (s *Session) NewSecret(env, prompt string) ([]byte, error) {
	if v, ok := os.LookupEnv(env); ok {
		return []byte(v), nil
	}
	first, err := s.Secret(env, prompt)
	if err != nil {
		return nil, err
	}
	again, err := s.Secret(env, "again: ")
	defer clear(again)
	if err != nil {
		clear(first)
		return nil, err
	}
	if !bytes.Equal(first, again) {
		clear(first)
		return nil, errors.New("the two entries differ")
	}
	return first, nil
}

// HexKey reads a hex-encoded symmetric key from env or the terminal.
func (s *Session) HexKey(env, what string) ([]byte, error) {
	text, err := s.Secret(env, what+" (hex): ")
	defer clear(text)
	if err != nil {
		return nil, err
	}
	key := make([]byte, hex.DecodedLen(len(text)))
	if _, err := hex.Decode(key, text); err != nil {
		clear(key)
		return nil, fmt.Errorf("the %s is not hex: %w", what, err)
	}
	return key, nil
}

// AdministrationKey reads the administration key in hex from PIV_ADMIN_KEY (or
// legacy PIV_MANAGEMENT_KEY) or prompts on the terminal.
func (s *Session) AdministrationKey() ([]byte, error) {
	env := "PIV_ADMIN_KEY"
	if _, ok := os.LookupEnv("PIV_ADMIN_KEY"); !ok {
		if _, ok := os.LookupEnv("PIV_MANAGEMENT_KEY"); ok {
			env = "PIV_MANAGEMENT_KEY"
		}
	}
	return s.HexKey(env, "administration key")
}

// PINPrompt implements piv.PINPrompt and translates PIN verification errors
// into messages naming the PIN that failed.
type PINPrompt struct {
	Session *Session
	ref     piv.Reference
	asked   bool
}

// Ask prompts for ref (or reads PIV_PIN).
func (p *PINPrompt) Ask(_ context.Context, ref piv.Reference) ([]byte, error) {
	p.ref, p.asked = ref, true
	return p.Session.Secret("PIV_PIN", ref.Name()+": ")
}

// Explain wraps err with a PIN-specific message if Ask was called.
func (p *PINPrompt) Explain(err error) error {
	if p.asked {
		return ExplainPIN(p.ref, err)
	}
	return err
}

// ExplainPIN translates card PIN/PUK errors into user-friendly explanations.
func ExplainPIN(ref piv.Reference, err error) error {
	say := func(format string, args ...any) error { return clierr.Explain(fmt.Sprintf(format, args...), err) }
	switch r, _ := piv.VerificationStatusOf(err); {
	case errors.Is(err, piv.ErrVerificationFailed):
		if r.Blocked && ref == piv.ApplicationPIN {
			return say("wrong %s, which is now blocked: set a new one with piv access unblock-pin", ref.Name())
		}
		if r.Blocked {
			return say("wrong %s, which is now blocked", ref.Name())
		}
		return say("wrong %s: %d tries left", ref.Name(), r.Retries)
	case errors.Is(err, piv.ErrBlocked) && ref == piv.ApplicationPIN:
		return say("the %s is blocked: set a new one with piv access unblock-pin", ref.Name())
	case errors.Is(err, piv.ErrBlocked):
		return say("the %s is blocked", ref.Name())
	case errors.Is(err, piv.ErrReferenceDataNotFound):
		return say("the card has no %s", ref.Name())
	case errors.Is(err, piv.ErrIncorrectData):
		return say("the card does not accept the new %s", ref.Name())
	}
	return err
}

// VerifyPrimary prompts for and verifies the card's primary PIN.
func VerifyPrimary(ctx context.Context, c *piv.Card, prompt *PINPrompt) error {
	ref, err := c.PrimaryPIN(ctx)
	if err != nil {
		return err
	}
	pin, err := prompt.Ask(ctx, ref)
	defer clear(pin)
	if err != nil {
		return err
	}
	return c.VerifyPIN(ctx, ref, pin)
}

// ReadGuarded runs read, verifying the primary PIN if the card responds with
// ErrSecurityNotSatisfied, and translates missing/empty object errors.
func ReadGuarded[T any](ctx context.Context, c *piv.Card, prompt *PINPrompt, object tlv.Tag, read func() (T, error)) (T, error) {
	v, err := read()
	if errors.Is(err, piv.ErrSecurityNotSatisfied) {
		if err = VerifyPrimary(ctx, c, prompt); err == nil {
			v, err = read()
		}
	}
	return v, NotHeld(object, err)
}

// NotHeld translates ErrEmpty / ErrNotFound for object into plain text.
func NotHeld(object tlv.Tag, err error) error {
	switch {
	case errors.Is(err, piv.ErrEmpty):
		return clierr.Explain(fmt.Sprintf("the card's %s (%v) is empty", render.ObjectName(object), object), err)
	case errors.Is(err, piv.ErrNotFound):
		return clierr.Explain(fmt.Sprintf("the card holds no %s (%v)", render.ObjectName(object), object), err)
	}
	return err
}

// SymmetricAlgorithms returns the algorithms to try for key: the explicit alg
// if non-zero, or those implied by len(key) (AES-192 before 3DES for 24 bytes).
func SymmetricAlgorithms(alg piv.Algorithm, what string, key []byte) ([]piv.Algorithm, error) {
	if alg != 0 {
		return []piv.Algorithm{alg}, nil
	}
	switch len(key) {
	case 16:
		return []piv.Algorithm{piv.AES128}, nil
	case 24:
		return []piv.Algorithm{piv.AES192, piv.TripleDES}, nil
	case 32:
		return []piv.Algorithm{piv.AES256}, nil
	}
	return nil, clierr.Usage("the %s is %d bytes, not 16, 24 or 32", what, len(key))
}

// TryAlgorithms calls try for each algorithm until one is not rejected as the
// wrong algorithm (6A86 / 6A80), returning the algorithm accepted or last error.
func TryAlgorithms(algs []piv.Algorithm, try func(piv.Algorithm) error) (piv.Algorithm, error) {
	var err error
	for _, alg := range algs {
		err = try(alg)
		if !errors.Is(err, piv.ErrIncorrectP1P2) && !errors.Is(err, piv.ErrIncorrectData) {
			return alg, err
		}
	}
	return 0, err
}

// Administer authenticates the administrator using key (mutually or one-way).
func Administer(ctx context.Context, c *piv.Card, key []byte, explicitAlg piv.Algorithm, oneWay bool) (piv.Algorithm, error) {
	algs, err := SymmetricAlgorithms(explicitAlg, "administration key", key)
	if err != nil {
		return 0, err
	}
	authenticate := c.AuthenticateAdministrator
	if oneWay {
		authenticate = c.AuthenticateAdministratorOneWay
	}
	alg, err := TryAlgorithms(algs, func(a piv.Algorithm) error { return authenticate(ctx, a, key) })
	return alg, explainAdministration(err)
}

func explainAdministration(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, piv.ErrSecurityNotSatisfied):
		return clierr.Explain("the card does not take that administration key", errors.Join(clierr.ErrWrongSecret, err))
	case errors.Is(err, piv.ErrIncorrectP1P2), errors.Is(err, piv.ErrIncorrectData):
		return fmt.Errorf("the card refuses the administration key's algorithm, or its exchange: set --admin-algorithm (%w)", err)
	}
	return err
}

// Administered reads the administration key, connects to the card, authenticates
// the administrator mutually, and runs fn.
func (s *Session) Administered(ctx context.Context, explicitAlg piv.Algorithm, fn func(*piv.Card) error) error {
	key, err := s.AdministrationKey()
	defer clear(key)
	if err != nil {
		return err
	}
	return s.OnCard(ctx, func(c *piv.Card) error {
		if _, err := Administer(ctx, c, key, explicitAlg, false); err != nil {
			return err
		}
		return fn(c)
	})
}
