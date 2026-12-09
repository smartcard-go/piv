package piv

import (
	"context"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv/internal/wire"
)

// generalAuthenticate sends GENERAL AUTHENTICATE, SP 800-73-5 part 2 §3.2.4,
// for the key ref with the algorithm alg, and returns the template the card
// answers request with: empty where the card answers with no data, as it does
// a response it checks.
func (c *Card) generalAuthenticate[T any](ctx context.Context, alg Algorithm, ref byte, request T) (wire.AuthenticationTemplate, error) {
	data, err := tlv.Marshal(wire.Authentication[T]{Template: request})
	if err != nil {
		return wire.AuthenticationTemplate{}, err
	}
	defer clear(data)
	resp, err := c.ch.Send(ctx, iso7816.Command{INS: wire.INSGeneralAuthenticate, P1: byte(alg), P2: ref, Data: data, Ne: iso7816.MaxNe})
	if err != nil {
		return wire.AuthenticationTemplate{}, err
	}
	if len(resp.Data) == 0 {
		return wire.AuthenticationTemplate{}, nil
	}
	var answer wire.Authentication[wire.AuthenticationTemplate]
	if err := tlv.Unmarshal(resp.Data, &answer); err != nil {
		clear(resp.Data)
		return wire.AuthenticationTemplate{}, errorf("the card's answer: %w", err)
	}
	return answer.Template, nil
}
