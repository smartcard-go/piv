package biometric

import (
	"encoding/binary"
	"testing"
)

// HeaderLength is the header's as the package reads and writes it.
func TestHeaderLength(t *testing.T) {
	if n := binary.Size(header{}); n != HeaderLength {
		t.Errorf("the header is %d bytes, HeaderLength %d", n, HeaderLength)
	}
}
