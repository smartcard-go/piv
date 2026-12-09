package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/pcsc"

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
	exitCodesSummary = `Exit codes:
   0 done      3 a wrong PIN, PUK or administration key   6 an empty object or slot
   1 failed    4 blocked                                  7 a signature that does not hold
   2 usage     5 no card, or no PIV application`
)

// The causes the command adds to the SDK's, for the exit codes.
var (
	errUsage       = errors.New("usage")
	errNoCard      = errors.New("no card")
	errWrongSecret = errors.New("wrong secret")
)

// reason is err's message without the "piv: " every error of the library's
// begins with, for a message of the command's own.
//
// A secret there was no terminal to ask for is the whole story, however deep
// in an operation it was asked for: that is what it says.
func reason(err error) string {
	if errors.Is(err, errNoTerminal) {
		if e, ok := errors.AsType[explained](err); ok {
			return e.msg
		}
	}
	return strings.TrimPrefix(err.Error(), "piv: ")
}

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
		errors.Is(err, piv.ErrCardNotAuthenticated),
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
