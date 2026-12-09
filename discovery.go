package piv

import (
	"context"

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

	// VCIWithoutPairingCode reports that the virtual contact interface is
	// established under secure messaging alone, without the pairing code
	// verified: bit 3 of the PIN usage policy, part 1 §3.3.2. Card management
	// systems leave it unset by default.
	VCIWithoutPairingCode bool

	// GlobalPINPrimary reports that the Global PIN is the one to ask for, where
	// the card has both.
	GlobalPINPrimary bool
}

// PINs are the PINs that satisfy the application's access rules, as the PIN
// usage policy names them, SP 800-73-5 part 1 §3.3.2, the one to ask the
// cardholder for first: the application PIN, which every card has, and the
// Global PIN where the card has one, first where GlobalPINPrimary says so.
func (d Discovery) PINs() []Reference {
	switch {
	case d.GlobalPIN && d.GlobalPINPrimary:
		return []Reference{GlobalPIN, ApplicationPIN}
	case d.GlobalPIN:
		return []Reference{ApplicationPIN, GlobalPIN}
	}
	return []Reference{ApplicationPIN}
}

// Discovery reads the card's Discovery Object: Get[Discovery].
func (c *Card) Discovery(ctx context.Context) (*Discovery, error) {
	return c.Get[Discovery](ctx)
}

// Tag is the Discovery Object's.
func (Discovery) Tag() Tag { return ObjectDiscovery }

// MarshalBinary writes the AID and the PIN usage policy, SP 800-73-5 part 1
// table 19 and §3.3.2.
func (d Discovery) MarshalBinary() ([]byte, error) {
	w := wire.Discovery{AID: d.AID}
	for _, f := range []struct {
		set bool
		bit byte
	}{
		{d.ApplicationPIN, wire.PolicyApplicationPIN},
		{d.GlobalPIN, wire.PolicyGlobalPIN},
		{d.OnCardComparison, wire.PolicyOCC},
		{d.VCI, wire.PolicyVCI},
		{d.VCIWithoutPairingCode, wire.PolicyNoPairingCode},
	} {
		if f.set {
			w.PINPolicy[0] |= f.bit
		}
	}
	if d.GlobalPIN {
		w.PINPolicy[1] = wire.PolicyApplicationPINFirst
		if d.GlobalPINPrimary {
			w.PINPolicy[1] = wire.PolicyGlobalPINFirst
		}
	}
	return tlv.Marshal(w)
}

// UnmarshalBinary reads the AID and the PIN usage policy of SP 800-73-5 part
// 1 §3.3.2.
func (d *Discovery) UnmarshalBinary(value []byte) error {
	var w wire.Discovery
	if err := tlv.Unmarshal(value, &w); err != nil {
		return errorf("%w", err)
	}
	which, first := w.PINPolicy[0], w.PINPolicy[1]
	*d = Discovery{
		AID:                   clone(w.AID),
		ApplicationPIN:        which&wire.PolicyApplicationPIN != 0,
		GlobalPIN:             which&wire.PolicyGlobalPIN != 0,
		OnCardComparison:      which&wire.PolicyOCC != 0,
		VCI:                   which&wire.PolicyVCI != 0,
		VCIWithoutPairingCode: which&wire.PolicyNoPairingCode != 0,
		GlobalPINPrimary:      first == wire.PolicyGlobalPINFirst,
	}
	return nil
}
