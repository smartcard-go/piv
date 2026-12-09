package piv

import (
	"fmt"
	"iter"
	"strconv"
	"strings"
)

// Slot is a key reference: a slot that holds a key, and the certificate that
// goes with it.
type Slot byte

const (
	SlotAuthentication     Slot = 0x9A // PIV authentication
	SlotSignature          Slot = 0x9C // digital signature
	SlotKeyManagement      Slot = 0x9D // key management
	SlotCardAuthentication Slot = 0x9E // card authentication

	// SlotAdministration is the PIV Card Application Administration Key's,
	// a symmetric key: [Card.AuthenticateAdministrator] uses it. It holds
	// no certificate.
	SlotAdministration Slot = 0x9B

	// SlotSecureMessaging is the secure messaging key's, whose CVC stands
	// for a certificate: [Card.SecureMessaging] uses it.
	SlotSecureMessaging Slot = 0x04
)

// The retired key management slots, 1 to 20.
const (
	firstRetired = 0x82
	lastRetired  = 0x95
)

// RetiredSlot is the slot of retired key management key n, from 1 to 20.
func RetiredSlot(n int) (Slot, bool) {
	if n < 1 || n > int(lastRetired-firstRetired)+1 {
		return 0, false
	}
	return firstRetired + Slot(n-1), true
}

// Slots ranges over every slot that can hold a certificate: the four of PIV,
// then the twenty retired key management slots.
func Slots() iter.Seq[Slot] {
	return func(yield func(Slot) bool) {
		for _, s := range []Slot{SlotAuthentication, SlotSignature, SlotKeyManagement, SlotCardAuthentication} {
			if !yield(s) {
				return
			}
		}
		for s := Slot(firstRetired); s <= lastRetired; s++ {
			if !yield(s) {
				return
			}
		}
	}
}

// Signing reports whether SP 800-73-5 part 2 §3.2.4 gives the slot's key to
// signing: the PIV authentication key, 9A, the digital signature key, 9C,
// and the card authentication key, 9E.
func (s Slot) Signing() bool {
	return s == SlotAuthentication || s == SlotSignature || s == SlotCardAuthentication
}

// Generation reports whether SP 800-73-5 part 2 §3.3.2 lets a key be
// generated in the slot with [Card.GenerateKey]: 9A, 9C, 9D and 9E. The
// retired key management keys are not generated on the card.
func (s Slot) Generation() bool {
	return s == SlotAuthentication || s == SlotSignature || s == SlotKeyManagement || s == SlotCardAuthentication
}

// KeyEstablishment reports whether SP 800-73-5 part 2 §3.2.4 gives the slot's
// key to key establishment, ECDH or RSA decryption: the key management key, 9D,
// and the retired ones, 82 to 95. The other keys sign.
func (s Slot) KeyEstablishment() bool {
	return s == SlotKeyManagement || (s >= firstRetired && s <= lastRetired)
}

// KeyEstablishmentSlots ranges over the slots whose keys establish keys: 9D,
// then the twenty retired key management slots.
func KeyEstablishmentSlots() iter.Seq[Slot] {
	return func(yield func(Slot) bool) {
		for s := range Slots() {
			if s.KeyEstablishment() && !yield(s) {
				return
			}
		}
	}
}

// CertificateObject is the data object that holds the slot's certificate, for
// [Card.Object].
func (s Slot) CertificateObject() (Tag, bool) {
	switch s {
	case SlotAuthentication:
		return 0x5FC105, true
	case SlotSignature:
		return 0x5FC10A, true
	case SlotKeyManagement:
		return 0x5FC10B, true
	case SlotCardAuthentication:
		return 0x5FC101, true
	case SlotAdministration, SlotSecureMessaging: // their keys have no certificate object
		return 0, false
	}
	if s >= firstRetired && s <= lastRetired {
		return 0x5FC10D + Tag(s-firstRetired), true
	}
	return 0, false
}

// SlotOfObject is the key slot whose certificate object is tag.
func SlotOfObject(tag Tag) (Slot, bool) {
	switch tag {
	case 0x5FC105:
		return SlotAuthentication, true
	case 0x5FC10A:
		return SlotSignature, true
	case 0x5FC10B:
		return SlotKeyManagement, true
	case 0x5FC101:
		return SlotCardAuthentication, true
	}
	if tag >= 0x5FC10D && tag <= 0x5FC10D+Tag(lastRetired-firstRetired) {
		return firstRetired + Slot(tag-0x5FC10D), true
	}
	return 0, false
}

// Name returns the slot's purpose without its key reference in hex, or its
// key reference in hex where the slot is not one SP 800-73-5 defines.
func (s Slot) Name() string {
	switch s {
	case SlotAuthentication:
		return "PIV authentication"
	case SlotSignature:
		return "digital signature"
	case SlotKeyManagement:
		return "key management"
	case SlotCardAuthentication:
		return "card authentication"
	case SlotAdministration:
		return "card application administration"
	case SlotSecureMessaging:
		return "secure messaging"
	}
	if s >= firstRetired && s <= lastRetired {
		return fmt.Sprintf("retired key management %d", s-firstRetired+1)
	}
	return fmt.Sprintf("%02X", byte(s))
}

func (s Slot) String() string {
	hexRef := fmt.Sprintf("%02X", byte(s))
	if name := s.Name(); name != hexRef {
		return fmt.Sprintf("%s (%s)", hexRef, name)
	}
	return hexRef
}

// UnmarshalText reads a certificate-holding key slot as its key reference in
// hex, such as 9a, or by name: authentication, signature, key-management,
// card-authentication, or retired-1 to retired-20. Non-certificate slots such
// as [SlotAdministration] and [SlotSecureMessaging] are rejected.
func (s *Slot) UnmarshalText(text []byte) error {
	name := strings.ToLower(string(text))
	switch name {
	case "authentication":
		*s = SlotAuthentication
		return nil
	case "signature":
		*s = SlotSignature
		return nil
	case "key-management":
		*s = SlotKeyManagement
		return nil
	case "card-authentication":
		*s = SlotCardAuthentication
		return nil
	}
	if n, ok := strings.CutPrefix(name, "retired-"); ok {
		if i, err := strconv.Atoi(n); err == nil {
			if r, ok := RetiredSlot(i); ok {
				*s = r
				return nil
			}
		}
	}
	if v, err := strconv.ParseUint(strings.TrimPrefix(name, "0x"), 16, 8); err == nil {
		if _, ok := Slot(v).CertificateObject(); ok {
			*s = Slot(v)
			return nil
		}
	}
	return errorf("%q is not a slot", text)
}

// MarshalText writes the slot as its key reference in hex.
func (s Slot) MarshalText() ([]byte, error) { return fmt.Appendf(nil, "%02X", byte(s)), nil }
