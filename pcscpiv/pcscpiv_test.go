package pcscpiv_test

import (
	"context"
	"errors"
	"testing"

	"github.com/smartcard-go/pcsc/pcsctest"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pcscpiv"
	"github.com/smartcard-go/piv/pivtest"
)

// notPIV is a card with no PIV application: it answers SELECT with 6A82.
func notPIV([]byte) ([]byte, error) { return []byte{0x6A, 0x82}, nil }

func TestDoFindsThePIVCard(t *testing.T) {
	svc := pcsctest.Use(t)
	svc.AddReader("Reader 0", &pcsctest.Card{ATR: "\x3B\x00", Respond: notPIV})
	card := pivtest.NewCard()
	card.SetPIN("123456", 3)
	svc.AddReader("Reader 1", &pcsctest.Card{ATR: "\x3B\x00", Respond: card.Respond})

	ran := 0
	st, err := pcscpiv.Do(t.Context(), func(c *piv.Card) (piv.VerificationStatus, error) {
		ran++
		return c.VerificationStatus(t.Context(), piv.ApplicationPIN)
	})
	if err != nil || ran != 1 || st.Retries != 3 {
		t.Errorf("Do = %+v, %v; ran %d times", st, err, ran)
	}

	_, err = pcscpiv.Do(t.Context(), func(*piv.Card) (struct{}, error) { return struct{}{}, nil }, pcscpiv.WithReader("Reader 0"))
	if !errors.Is(err, piv.ErrNotFound) {
		t.Errorf("Do in a reader without PIV = %v, want ErrNotFound", err)
	}
}

func TestDoWithNoPIVCard(t *testing.T) {
	svc := pcsctest.Use(t)
	svc.AddReader("Reader 0", &pcsctest.Card{ATR: "\x3B\x00", Respond: notPIV})
	_, err := pcscpiv.Do(t.Context(), func(*piv.Card) (struct{}, error) {
		t.Error("fn ran")
		return struct{}{}, nil
	})
	if !errors.Is(err, pcscpiv.ErrNoCard) {
		t.Errorf("Do = %v, want ErrNoCard", err)
	}
}

func TestDoTracesThroughWithTransmitter(t *testing.T) {
	svc := pcsctest.Use(t)
	svc.AddReader("Reader 0", &pcsctest.Card{ATR: "\x3B\x00", Respond: pivtest.NewCard().Respond})
	var commands int
	_, err := pcscpiv.Do(t.Context(), func(*piv.Card) (struct{}, error) { return struct{}{}, nil },
		pcscpiv.WithTransmitter(func(t piv.Transmitter) piv.Transmitter { return counting{t, &commands} }))
	if err != nil || commands != 1 {
		t.Errorf("Do = %v, %d commands, want SELECT alone", err, commands)
	}
}

type counting struct {
	piv.Transmitter
	n *int
}

func (c counting) Transmit(ctx context.Context, command []byte) ([]byte, error) {
	*c.n++
	return c.Transmitter.Transmit(ctx, command)
}
