package clierr_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/pcsc"

	"github.com/smartcard-go/piv"
	pivclierr "github.com/smartcard-go/piv/cmd/piv/internal/clierr"
)

func TestExitCodeAndReason(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"nil", nil, pivclierr.ExitOK},
		{"canceled", context.Canceled, pivclierr.ExitInterrupted},
		{"usage", pivclierr.Usage("bad arg"), pivclierr.ExitUsage},
		{"wrapped usage", fmt.Errorf("flag: %w", pivclierr.Usage("bad arg")), pivclierr.ExitUsage},
		{"blocked", piv.ErrBlocked, pivclierr.ExitBlocked},
		{"wrong secret", pivclierr.ErrWrongSecret, pivclierr.ExitWrongSecret},
		{"no card", pcsc.ErrNoSmartcard, pivclierr.ExitNoCard},
		{"empty", piv.ErrNotFound, pivclierr.ExitEmpty},
		{"revoked", pivclierr.ErrRevoked, pivclierr.ExitNotVerified},
		{"generic", errors.New("boom"), pivclierr.ExitFailure},
	} {
		if got := pivclierr.ExitCode(tc.err); got != tc.want {
			t.Errorf("%s: ExitCode = %d, want %d", tc.name, got, tc.want)
		}
	}

	if got := clierr.ExitCode(pivclierr.Usage("bad arg")); got != clierr.ExitUsage {
		t.Errorf("clikit ExitCode(piv Usage) = %d, want %d", got, clierr.ExitUsage)
	}

	if got := pivclierr.Reason(errors.New("piv: something failed")); got != "something failed" {
		t.Errorf("Reason(piv:) = %q", got)
	}
	noTerm := fmt.Errorf("outer: %w", pivclierr.Explain("PIN: no terminal; set PIV_PIN", pivclierr.ErrNoTerminal))
	if got := pivclierr.Reason(noTerm); got != "PIN: no terminal; set PIV_PIN" {
		t.Errorf("Reason(ErrNoTerminal) = %q", got)
	}
}
