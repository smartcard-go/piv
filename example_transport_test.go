package piv_test

import (
	"context"
	"fmt"
	"log"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
)

// tracing is a Transport over another, that prints the instruction of each
// command it carries. A Transport to a card across a network or a relay is
// written the same way: one method, Transact, that holds the card for one
// transaction and hands fn what sends it commands.
type tracing struct{ card *pivtest.Card }

func (t tracing) Transact(ctx context.Context, fn func(piv.Transmitter) error) error {
	return t.card.Transact(ctx, func(c *pivtest.Card) error {
		return fn(printing{c})
	})
}

// printing is a Transmitter that prints each command's instruction.
type printing struct{ piv.Transmitter }

func (p printing) Transmit(ctx context.Context, command []byte) ([]byte, error) {
	if len(command) > 1 {
		fmt.Printf("INS %02X\n", command[1])
	}
	return p.Transmitter.Transmit(ctx, command)
}

// A Transport of one's own: here, one that traces what is sent to the card.
func ExampleTransport() {
	ctx := context.Background()
	card := pivtest.NewCard()

	_, err := piv.Do(ctx, tracing{card}, func(c *piv.Card) (*piv.Discovery, error) {
		return c.Discovery(ctx)
	})
	if err != nil {
		log.Fatal(err)
	}
	// Output:
	// INS A4
	// INS CB
}
