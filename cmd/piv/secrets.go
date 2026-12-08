package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"golang.org/x/term"
)

// askSecret asks for a secret on the terminal without echoing it. It is a
// variable so that the tests, which have no terminal, can answer.
var askSecret = func(prompt string) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("no terminal to ask on")
	}
	_, _ = fmt.Fprint(os.Stderr, prompt)
	b, err := term.ReadPassword(fd)
	_, _ = fmt.Fprintln(os.Stderr)
	return b, err
}

// secret is what the environment variable env holds, or else what the
// terminal is asked for. The caller clears it.
func secret(env, prompt string) ([]byte, error) {
	if v, ok := os.LookupEnv(env); ok {
		return []byte(v), nil
	}
	b, err := askSecret(prompt)
	if err != nil {
		return nil, fmt.Errorf("%s %w; or set %s", prompt, err, env)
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
