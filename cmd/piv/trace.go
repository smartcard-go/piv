package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"strings"

	"github.com/smartcard-go/iso7816"

	"github.com/smartcard-go/piv"
)

// tracer writes each command it transmits, and the answer, to w, with what
// is secret left out: PINs, the PUK, the administration key's exchange, and
// what a key decrypts or agrees.
type tracer struct {
	t      iso7816.Transmitter
	w      io.Writer
	secret bool // the last command's answer is secret, as are its GET RESPONSEs
}

func (tr *tracer) Transmit(ctx context.Context, command []byte) ([]byte, error) {
	c, err := iso7816.ParseCommand(command)
	if err == nil {
		hideCommand, hideAnswer := secrets(c)
		if c.INS != piv.INSGetResponse {
			tr.secret = hideAnswer
		}
		data := traceData(c.Data, hideCommand)
		_, _ = fmt.Fprintf(tr.w, "> %02X %02X %02X %02X%s\n", c.CLA, c.INS, c.P1, c.P2, data)
	}
	answer, err := tr.t.Transmit(ctx, command)
	if err != nil {
		_, _ = fmt.Fprintf(tr.w, "< %v\n", err)
		return answer, err
	}
	if n := len(answer); n >= 2 {
		s := iso7816.Status(uint16(answer[n-2])<<8 | uint16(answer[n-1]))
		_, _ = fmt.Fprintf(tr.w, "<%s %04X (%s)\n", traceData(answer[:n-2], tr.secret), uint16(s), describeStatusWord(s))
	}
	return answer, nil
}

// traceData is data as a trace shows it: in hex, after a space, or how long
// it is where it is secret.
func traceData(data []byte, secret bool) string {
	switch {
	case len(data) == 0:
		return ""
	case secret:
		return fmt.Sprintf(" (%d bytes, secret)", len(data))
	}
	return " " + strings.ToUpper(hex.EncodeToString(data))
}

// describeStatusWord says what a status word means, without the word itself.
func describeStatusWord(s iso7816.Status) string {
	if n, ok := s.MoreData(); ok {
		return fmt.Sprintf("%d more bytes", n)
	}
	return strings.TrimSuffix(s.Error(), fmt.Sprintf(" (%04X)", uint16(s)))
}

// secrets reports whether c's data, and its answer, are secret.
func secrets(c iso7816.Command) (command, answer bool) {
	switch c.INS {
	case piv.INSVerify, piv.INSChangeReference, piv.INSResetRetryCounter:
		return true, false
	case piv.INSGeneralAuthenticate:
		switch s := piv.Slot(c.P2); {
		case s == piv.SlotAdministration:
			return true, true
		case s.KeyEstablishment():
			return false, true // a decrypted key or agreed secret
		}
	}
	return false, false
}
