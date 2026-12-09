package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/term"
)

// errNoTerminal is a secret to ask for where there is no terminal to ask on,
// such as in a script.
var errNoTerminal = errors.New("no terminal to ask on")

// askSecret asks for a secret on the terminal without echoing it: the
// controlling terminal, not standard input, which may be the data a command
// reads. It is a variable so that the tests, which have no terminal, can
// answer.
var askSecret = func(prompt string) ([]byte, error) {
	in, out, err := openTerminal()
	if err != nil {
		return nil, errNoTerminal
	}
	defer closeTerminal(in, out)
	if !term.IsTerminal(int(in.Fd())) {
		return nil, errNoTerminal
	}
	_, _ = fmt.Fprint(out, prompt)
	b, err := term.ReadPassword(int(in.Fd()))
	_, _ = fmt.Fprintln(out)
	return b, err
}

func closeTerminal(in, out *os.File) {
	_ = in.Close()
	if out != in {
		_ = out.Close()
	}
}

// secret is what the environment variable env holds, or else what the
// terminal is asked for. The caller clears it.
func secret(env, prompt string) ([]byte, error) {
	if v, ok := os.LookupEnv(env); ok {
		return []byte(v), nil
	}
	warnCleartext(map[string]string{
		"PIV_PIN": "the PIN", "PIV_NEW_PIN": "the PIN", "PIV_PUK": "the PUK", "PIV_NEW_PUK": "the PUK",
	}[env]) // before it is typed, so that it need not be
	b, err := askSecret(prompt)
	switch {
	case errors.Is(err, errNoTerminal):
		what := strings.TrimSuffix(prompt, ": ")
		return nil, explained{msg: fmt.Sprintf("%s: no terminal to ask on; set %s", what, env), err: err}
	case err != nil:
		return nil, fmt.Errorf("%s%w", prompt, err)
	}
	return b, nil
}

// newSecret is a new value: from env, or asked for twice on the terminal, so
// that a typing mistake is not what the card takes.
func newSecret(env, prompt string) ([]byte, error) {
	if v, ok := os.LookupEnv(env); ok {
		return []byte(v), nil
	}
	first, err := secret(env, prompt)
	if err != nil {
		return nil, err
	}
	again, err := secret(env, "again: ")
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
