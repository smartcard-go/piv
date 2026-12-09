package clierr_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/smartcard-go/pcsc"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/cmd/piv/internal/clierr"
)

func TestExitCodeAndReason(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"nil", nil, clierr.ExitOK},
		{"canceled", context.Canceled, clierr.ExitInterrupted},
		{"usage", clierr.Usage("bad arg"), clierr.ExitUsage},
		{"blocked", piv.ErrBlocked, clierr.ExitBlocked},
		{"wrong secret", clierr.ErrWrongSecret, clierr.ExitWrongSecret},
		{"no card", pcsc.ErrNoSmartcard, clierr.ExitNoCard},
		{"empty", piv.ErrNotFound, clierr.ExitEmpty},
		{"revoked", clierr.ErrRevoked, clierr.ExitNotVerified},
		{"generic", errors.New("boom"), clierr.ExitFailure},
	} {
		if got := clierr.ExitCode(tc.err); got != tc.want {
			t.Errorf("%s: ExitCode = %d, want %d", tc.name, got, tc.want)
		}
	}

	if got := clierr.Reason(errors.New("piv: something failed")); got != "something failed" {
		t.Errorf("Reason(piv:) = %q", got)
	}
	noTerm := fmt.Errorf("outer: %w", clierr.Explain("PIN: no terminal; set PIV_PIN", clierr.ErrNoTerminal))
	if got := clierr.Reason(noTerm); got != "PIN: no terminal; set PIV_PIN" {
		t.Errorf("Reason(ErrNoTerminal) = %q", got)
	}
}
