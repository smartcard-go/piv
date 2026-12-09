package main

import (
	"context"
	"fmt"
	"io"

	"github.com/smartcard-go/iso7816"

	"github.com/smartcard-go/piv"
)

// contactless reports whether atr is a contactless card's: the ATR a PC/SC
// reader makes for one, PC/SC part 3 §3.1.3.2.3, 3B 8n 80 01 and the card's
// historical bytes. A card over NFC, such as a YubiKey or a Token2 card on a
// contactless reader, has one; a card in a contact slot, or a key over USB,
// answers with its own.
func contactless(atr []byte) bool {
	return len(atr) >= 4 && atr[0] == 0x3B && atr[1]&0xF0 == 0x80 && atr[2] == 0x80 && atr[3] == 0x01
}

// cleartext is the warning of the connection a command speaks to its card
// over, where the card is contactless and neither --secure nor --pair
// protects what goes to it: a PIN, the PUK or a finger's minutiae, which
// anyone near enough with a receiver could capture. It is given once, before
// the first secret is asked for, or, where the secret comes from the
// environment, sent. The command line runs one command at a time.
var cleartext struct {
	w      io.Writer // where to warn; nil where there is nothing to warn of
	warned bool
}

// warnCleartext warns that what goes to the card in the clear, unless
// there is nothing to warn of, or the warning was given.
func warnCleartext(what string) {
	if cleartext.w == nil || cleartext.warned || what == "" {
		return
	}
	cleartext.warned = true
	_, _ = fmt.Fprintf(cleartext.w, "warning: %s goes to the card over NFC unencrypted, where a nearby receiver could capture it;\n"+
		"         a card with secure messaging protects it with --secure or --pair\n", what)
}

// cleartextWarner warns before it sends a secret in the clear: the last
// moment to, where no prompt asked for it.
type cleartextWarner struct {
	t iso7816.Transmitter
}

func (cw cleartextWarner) Transmit(ctx context.Context, command []byte) ([]byte, error) {
	if c, err := iso7816.ParseCommand(command); err == nil {
		warnCleartext(secretInClear(c))
	}
	return cw.t.Transmit(ctx, command)
}

// secretInClear is what secret c carries unprotected, or nothing: the data
// of VERIFY, CHANGE REFERENCE DATA and RESET RETRY COUNTER, where c is not
// under secure messaging. VERIFY without data only asks for the status. The
// administration key never travels: its exchange is a challenge and a
// response.
func secretInClear(c iso7816.Command) string {
	if c.CLA&0x0C != 0 || len(c.Data) == 0 { // secure messaging, ISO/IEC 7816-4 §5.4.1; or no data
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
		return "the PUK, with the new PIN,"
	}
	return ""
}
