package session

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/smartcard-go/iso7816"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/cmd/piv/internal/clierr"
)

// Contactless reports whether atr is a PC/SC contactless ATR (PC/SC part 3
// §3.1.3.2.3: 3B 8n 80 01 ...).
func Contactless(atr []byte) bool {
	return len(atr) >= 4 && atr[0] == 0x3B && atr[1]&0xF0 == 0x80 && atr[2] == 0x80 && atr[3] == 0x01
}

// CleartextState tracks whether an unencrypted-NFC warning has been emitted on
// the active connection.
type CleartextState struct {
	w      io.Writer
	warned bool
}

// Warned reports whether a cleartext NFC warning has already been emitted.
func (c *CleartextState) Warned() bool { return c.warned }

// Warn emits a one-time warning when sending what over NFC without secure messaging.
func (c *CleartextState) Warn(what string) {
	if c == nil || c.w == nil || c.warned || what == "" {
		return
	}
	c.warned = true
	_, _ = fmt.Fprintf(c.w, "warning: %s is sent over NFC unencrypted\n", what)
}

type cleartextWarner struct {
	t     iso7816.Transmitter
	state *CleartextState
}

func (cw cleartextWarner) Transmit(ctx context.Context, command []byte) ([]byte, error) {
	if c, err := iso7816.ParseCommand(command); err == nil {
		cw.state.Warn(secretInClear(c))
	}
	return cw.t.Transmit(ctx, command)
}

func secretInClear(c iso7816.Command) string {
	if c.CLA&0x0C != 0 || len(c.Data) == 0 {
		return ""
	}
	switch c.INS {
	case piv.INSVerify:
		if r := piv.Reference(c.P2); r == piv.PrimaryFingerOCC || r == piv.SecondaryFingerOCC {
			return "the finger's minutiae"
		}
		return "the PIN"
	case piv.INSChangeReference:
		if piv.Reference(c.P2) == piv.PUK {
			return "the PUK"
		}
		return "the PIN"
	case piv.INSResetRetryCounter:
		return "the PUK"
	}
	return ""
}

func (s *Session) secure(ctx context.Context, c *piv.Card) (*piv.Card, error) {
	if !s.Config.Secure && !s.Config.Pair {
		return c, nil
	}
	var smOpts piv.SecureMessagingOptions
	switch {
	case s.Config.SMRoots != "":
		b, err := os.ReadFile(s.Config.SMRoots)
		if err != nil {
			return nil, clierr.Usage("--sm-roots %s: %v", s.Config.SMRoots, err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(b) {
			return nil, clierr.Usage("--sm-roots %s: contains no PEM certificates", s.Config.SMRoots)
		}
		smOpts.Verify.Roots = roots
	case s.Config.InsecureSM:
		if s.Config.ErrWriter != nil {
			_, _ = fmt.Fprintln(s.Config.ErrWriter, "warning: secure messaging without --sm-roots does not authenticate the card")
		}
		smOpts.SignerTrusted = true
	default:
		return nil, clierr.Usage("--secure and --pair require --sm-roots FILE (or PIV_SM_ROOTS) to authenticate the card, or --insecure-sm to skip verification")
	}
	sm, err := c.SecureMessaging(ctx, &smOpts)
	if err != nil {
		return nil, clierr.Explain("secure messaging: "+strings.TrimPrefix(ExplainReaderError(err), "piv: secure messaging: "), err)
	}
	if s.Config.Trace && s.Config.ErrWriter != nil {
		_, _ = fmt.Fprintf(s.Config.ErrWriter, "# secure messaging with %v, cipher suite %s: what follows is encrypted\n",
			sm.CardUUID(), suiteName(sm.CVC.Suite()))
	}
	if s.Config.Pair {
		code, err := s.Secret("PIV_PAIRING_CODE", "pairing code: ")
		defer clear(code)
		if err != nil {
			return nil, err
		}
		if err := sm.VerifyPIN(ctx, piv.PairingCodeReference, code); err != nil {
			msg := "the pairing code: " + ExplainReaderError(err)
			if errors.Is(err, piv.ErrAuthenticationFailed) {
				msg = "the pairing code is wrong: the virtual contact interface stays closed"
			}
			return nil, clierr.Explain(msg, err)
		}
	}
	return sm.Card, nil
}

func suiteName(a piv.Algorithm) string {
	if a == piv.CipherSuite7 {
		return "7 (P-384, AES-256)"
	}
	return "2 (P-256, AES-128)"
}
