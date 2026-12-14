package session

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/smartcard-go/iso7816"

	"github.com/smartcard-go/piv"
)

type stubTransmitter func([]byte) ([]byte, error)

func (f stubTransmitter) Transmit(_ context.Context, cmd []byte) ([]byte, error) {
	return f(cmd)
}

func TestCleartextWarnerAndSecretInClear(t *testing.T) {
	cases := []struct {
		cmd  iso7816.Command
		want string
	}{
		{iso7816.Command{INS: piv.INSVerify, P2: byte(piv.ApplicationPIN), Data: []byte("123456")}, "the PIN"},
		{iso7816.Command{INS: piv.INSVerify, P2: byte(piv.PrimaryFingerOCC), Data: []byte{1, 2}}, "the finger's minutiae"},
		{iso7816.Command{INS: piv.INSChangeReference, P2: byte(piv.PUK), Data: []byte("12345678")}, "the PUK"},
		{iso7816.Command{INS: piv.INSChangeReference, P2: byte(piv.ApplicationPIN), Data: []byte("123456")}, "the PIN"},
		{iso7816.Command{INS: piv.INSResetRetryCounter, P2: byte(piv.ApplicationPIN), Data: []byte("12345678")}, "the PUK"},
		{iso7816.Command{CLA: 0x0C, INS: piv.INSVerify, P2: byte(piv.ApplicationPIN), Data: []byte("123456")}, ""},
		{iso7816.Command{INS: piv.INSVerify, P2: byte(piv.ApplicationPIN)}, ""},
	}
	for _, tc := range cases {
		if got := secretInClear(tc.cmd); got != tc.want {
			t.Errorf("secretInClear(%+v) = %q, want %q", tc.cmd, got, tc.want)
		}
	}

	var buf bytes.Buffer
	state := &CleartextState{w: &buf}
	cw := cleartextWarner{
		t:     stubTransmitter(func([]byte) ([]byte, error) { return []byte{0x90, 0x00}, nil }),
		state: state,
	}
	raw, err := (iso7816.Command{INS: piv.INSVerify, P2: byte(piv.ApplicationPIN), Data: []byte("123456")}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cw.Transmit(t.Context(), raw); err != nil {
		t.Fatal(err)
	}
	if _, err := cw.Transmit(t.Context(), raw); err != nil {
		t.Fatal(err)
	}
	if !state.Warned() || strings.Count(buf.String(), "warning:") != 1 {
		t.Errorf("expected single warning, got:\n%s", buf.String())
	}
}

func TestTracerRedactsSecrets(t *testing.T) {
	var buf bytes.Buffer
	tr := &tracer{
		t: stubTransmitter(func([]byte) ([]byte, error) {
			return []byte{0xDE, 0xAD, 0x61, 0x04}, nil
		}),
		w: &buf,
	}
	adminCmd, err := (iso7816.Command{
		INS:  piv.INSGeneralAuthenticate,
		P1:   byte(piv.AES128),
		P2:   byte(piv.SlotAdministration),
		Data: []byte{0x01, 0x02, 0x03},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Transmit(t.Context(), adminCmd); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "010203") || strings.Contains(out, "DEAD") {
		t.Errorf("tracer leaked secret bytes:\n%s", out)
	}
	if !strings.Contains(out, "(3 bytes, secret)") || !strings.Contains(out, "(2 bytes, secret)") || !strings.Contains(out, "4 more bytes") {
		t.Errorf("unexpected trace output:\n%s", out)
	}
	if suiteName(piv.CipherSuite7) != "7 (P-384, AES-256)" || suiteName(piv.CipherSuite2) != "2 (P-256, AES-128)" {
		t.Error("suiteName mismatch")
	}
}
