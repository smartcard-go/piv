// Package clierr defines the CLI's sentinel errors, user-facing error
// explanations, and script-stable exit codes.
package clierr

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/pcsc"

	"github.com/smartcard-go/piv"
)

// Exit codes a script can tell failures apart by.
const (
	ExitOK          = 0
	ExitFailure     = 1
	ExitUsage       = 2
	ExitWrongSecret = 3 // a wrong PIN, PUK or administration key
	ExitBlocked     = 4
	ExitNoCard      = 5 // no reader, no card, or no PIV application
	ExitEmpty       = 6 // the object or slot is empty
	ExitNotVerified = 7 // a signature or an authentication that does not hold
	ExitInterrupted = 130
)

// Summary is the exit-code reference printed in the root command's help.
const Summary = `Exit codes:
   0 done      3 a wrong PIN, PUK or administration key   6 an empty object or slot
   1 failed    4 blocked                                  7 a signature that does not hold
   2 usage     5 no card, or no PIV application`

// Sentinel causes the CLI adds to package piv's errors for exit-code mapping.
var (
	ErrUsage       = errors.New("usage")
	ErrNoCard      = errors.New("no card")
	ErrWrongSecret = errors.New("wrong secret")
	ErrNoTerminal  = errors.New("no terminal to ask on")
	ErrRevoked     = errors.New("revoked")
)

// Explained is an error phrased in the CLI's words while preserving its cause
// for errors.Is and errors.As.
type Explained struct {
	Msg string
	Err error
}

func (e Explained) Error() string { return e.Msg }

func (e Explained) Unwrap() error { return e.Err }

// Explain wraps err with a human-readable CLI message.
func Explain(msg string, err error) error {
	return Explained{Msg: msg, Err: err}
}

// Usage returns a usage error matching ErrUsage.
func Usage(format string, args ...any) error {
	return Explained{Msg: fmt.Sprintf(format, args...), Err: ErrUsage}
}

// Reason returns err's message without package piv's leading "piv: " prefix.
// A missing-terminal prompt error is surfaced directly regardless of wrapping.
func Reason(err error) string {
	if errors.Is(err, ErrNoTerminal) {
		if e, ok := errors.AsType[Explained](err); ok {
			return e.Msg
		}
	}
	return strings.TrimPrefix(err.Error(), "piv: ")
}

// ExitCode maps err to a process exit code.
func ExitCode(err error) int {
	if err == nil {
		return ExitOK
	}
	switch {
	case errors.Is(err, context.Canceled):
		return ExitInterrupted
	case errors.Is(err, ErrUsage):
		return ExitUsage
	case isBlocked(err):
		return ExitBlocked
	case errors.Is(err, piv.ErrVerificationFailed), errors.Is(err, ErrWrongSecret):
		return ExitWrongSecret
	case errors.Is(err, ErrNoCard), errors.Is(err, pcsc.ErrNoSmartcard), errors.Is(err, pcsc.ErrNoReadersAvailable):
		return ExitNoCard
	case errors.Is(err, piv.ErrNotFound), errors.Is(err, piv.ErrEmpty):
		return ExitEmpty
	case errors.Is(err, piv.ErrSignature),
		errors.Is(err, cms.ErrVerification),
		errors.Is(err, piv.ErrAdministratorNotAuthenticated),
		errors.Is(err, piv.ErrCardNotAuthenticated),
		errors.Is(err, ErrRevoked),
		errors.Is(err, piv.ErrSecureMessaging):
		return ExitNotVerified
	}
	return ExitFailure
}

func isBlocked(err error) bool {
	r, _ := piv.VerificationStatusOf(err)
	return r.Blocked
}
