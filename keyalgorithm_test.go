package piv

import "testing"

// Each of SP 800-78-5's algorithms is named once, and does what part 2
// §3.2.4 gives its keys: every one signs, and RSA decrypts where ECC agrees.
func TestTheStandardAlgorithms(t *testing.T) {
	seen := map[Algorithm]bool{}
	for _, a := range standardAlgorithms {
		_, signs := a.(KeySigner)
		_, decrypts := a.(KeyDecrypter)
		_, agrees := a.(KeyAgreer)
		switch {
		case seen[a.ID()]:
			t.Errorf("%v is in the table twice", a.ID())
		case !signs:
			t.Errorf("%v does not sign", a.ID())
		case decrypts == agrees:
			t.Errorf("%v decrypts %v, agrees %v: one or the other", a.ID(), decrypts, agrees)
		}
		seen[a.ID()] = true
		if got, ok := keyAlgorithmFor(a.ID(), nil); !ok || got != a {
			t.Errorf("keyAlgorithmFor(%v) = %v, %v", a.ID(), got, ok)
		}
	}
}
