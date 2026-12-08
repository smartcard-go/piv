package piv

import (
	"context"
	"slices"

	"github.com/smartcard-go/iso7816/tlv"

	"github.com/smartcard-go/piv/internal/wire"
)

// Discovery is the Discovery Object: which PINs the card has, and which comes
// first.
type Discovery struct {
	// AID is the PIV application's.
	AID []byte

	// ApplicationPIN and GlobalPIN report which PINs satisfy the
	// application's access rules; OnCardComparison, that a fingerprint matched
	// on the card does; and VCI, that the card has a virtual contact interface.
	ApplicationPIN, GlobalPIN, OnCardComparison, VCI bool

	// GlobalPINPrimary reports that the Global PIN is the one to ask for, where
	// the card has both.
	GlobalPINPrimary bool
}

// Discovery reads the card's Discovery Object.
func (c *Card) Discovery(ctx context.Context) (*Discovery, error) {
	return c.Read(ctx, ObjectDiscovery, parseDiscovery)
}

// parseDiscovery reads the AID and the PIN usage policy of SP 800-73-5 part 1
// §3.3.2.
func parseDiscovery(value []byte) (*Discovery, error) {
	var w wire.Discovery
	if err := tlv.Unmarshal(value, &w); err != nil {
		return nil, err
	}
	which, first := w.PINPolicy[0], w.PINPolicy[1]
	return &Discovery{
		AID:              slices.Clone(w.AID),
		ApplicationPIN:   which&wire.PolicyApplicationPIN != 0,
		GlobalPIN:        which&wire.PolicyGlobalPIN != 0,
		OnCardComparison: which&wire.PolicyOCC != 0,
		VCI:              which&wire.PolicyVCI != 0,
		GlobalPINPrimary: first == wire.PolicyGlobalPINFirst,
	}, nil
}
