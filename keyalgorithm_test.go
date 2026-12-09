package piv

import "testing"

// Each entry of the table is whole, and named once: a new algorithm cannot
// be half added.
func TestTheKeyAlgorithmTable(t *testing.T) {
	seen := map[Algorithm]bool{}
	for _, a := range keyAlgorithms {
		switch {
		case seen[a.id]:
			t.Errorf("%v is in the table twice", a.id)
		case a.of == nil || a.parse == nil:
			t.Errorf("%v cannot tell or read its public keys", a.id)
		case a.sign == nil && a.decrypt == nil && a.agree == nil:
			t.Errorf("%v does nothing with its keys", a.id)
		case (a.sign != nil) != (a.challenge != 0):
			t.Errorf("%v signs, or is challenged, but not both", a.id)
		}
		seen[a.id] = true
		if got, ok := keyAlgorithmFor(a.id); !ok || got != a {
			t.Errorf("keyAlgorithmFor(%v) = %v, %v", a.id, got, ok)
		}
	}
}
