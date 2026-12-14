package session

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"strings"

	"github.com/smartcard-go/iso7816"

	"github.com/smartcard-go/piv"
)

// tracer logs APDUs to w while redacting sensitive command and response payloads.
type tracer struct {
	t      iso7816.Transmitter
	w      io.Writer
	secret bool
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

func traceData(data []byte, secret bool) string {
	switch {
	case len(data) == 0:
		return ""
	case secret:
		return fmt.Sprintf(" (%d bytes, secret)", len(data))
	}
	return " " + strings.ToUpper(hex.EncodeToString(data))
}

func describeStatusWord(s iso7816.Status) string {
	if n, ok := s.MoreData(); ok {
		return fmt.Sprintf("%d more bytes", n)
	}
	return strings.TrimSuffix(s.Error(), fmt.Sprintf(" (%04X)", uint16(s)))
}

func secrets(c iso7816.Command) (command, answer bool) {
	switch c.INS {
	case piv.INSVerify, piv.INSChangeReference, piv.INSResetRetryCounter:
		return true, false
	case piv.INSGetData:
		if isSensitiveObject(c.Data) {
			return false, true
		}
	case piv.INSPutData:
		if isSensitiveObject(c.Data) {
			return true, false
		}
	case piv.INSGeneralAuthenticate:
		switch s := piv.Slot(c.P2); {
		case s == piv.SlotAdministration:
			return true, true
		case s == piv.SlotCardAuthentication && isSymmetricAlg(piv.Algorithm(c.P1)):
			return true, true
		case s.KeyEstablishment():
			return false, true
		}
	}
	return false, false
}

func isSymmetricAlg(alg piv.Algorithm) bool {
	return alg == piv.TripleDES || alg == piv.AES128 || alg == piv.AES192 || alg == piv.AES256
}

func isSensitiveObject(data []byte) bool {
	// GET DATA / PUT DATA starts with 5C <len> <tag bytes...>.
	if len(data) < 5 || data[0] != 0x5C || data[1] != 0x03 {
		return false
	}
	tag := piv.Tag(uint32(data[2])<<16 | uint32(data[3])<<8 | uint32(data[4]))
	return tag == piv.ObjectPairingCode || tag == piv.ObjectPrintedInformation
}
