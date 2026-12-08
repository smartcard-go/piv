package piv

import (
	"context"
	"fmt"
	"slices"

	"github.com/smartcard-go/iso7816/tlv"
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

// parseDiscovery reads the AID, 4F, and the PIN usage policy, 5F2F, of SP
// 800-73-4 part 1 §3.3.2.
func parseDiscovery(value []byte) (*Discovery, error) {
	var d Discovery
	if aid, ok := tlv.Find(value, 0x4F); ok {
		d.AID = slices.Clone(aid)
	}
	policy, ok := tlv.Find(value, 0x5F2F)
	if !ok || len(policy) != 2 {
		return nil, fmt.Errorf("a PIN usage policy of %d bytes", len(policy))
	}
	d.ApplicationPIN = policy[0]&0x40 != 0
	d.GlobalPIN = policy[0]&0x20 != 0
	d.OnCardComparison = policy[0]&0x10 != 0
	d.VCI = policy[0]&0x08 != 0
	d.GlobalPINPrimary = policy[1] == 0x20
	return &d, nil
}
