package cmac

import (
	"bytes"
	"crypto/aes"
	"encoding/hex"
	"strings"
	"testing"
)

func unhex(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		panic(err)
	}
	return b
}

// The message of RFC 4493 §4 and SP 800-38B Appendix D, of which each
// example MACs the first 0, 16, 40 or 64 bytes.
var message = unhex("6bc1bee2 2e409f96 e93d7e11 7393172a ae2d8a57 1e03ac9c 9eb76fac 45af8e51" +
	"30c81c46 a35ce411 e5fbc119 1a0a52ef f69f2445 df4f9b17 ad2b417b e66c3710")

func TestVectors(t *testing.T) {
	for _, tc := range []struct {
		name, key string
		tags      [4]string // of 0, 16, 40 and 64 bytes
	}{
		{
			"AES-128, RFC 4493 §4", "2b7e1516 28aed2a6 abf71588 09cf4f3c",
			[4]string{"bb1d6929 e9593728 7fa37d12 9b756746", "070a16b4 6b4d4144 f79bdd9d d04a287c", "dfa66747 de9ae630 30ca3261 1497c827", "51f0bebf 7e3b9d92 fc497417 79363cfe"},
		},
		{
			"AES-256, SP 800-38B D.3", "603deb10 15ca71be 2b73aef0 857d7781 1f352c07 3b6108d7 2d9810a3 0914dff4",
			[4]string{"028962f6 1b7bf89e fc6b551f 4667d983", "28a7023f 452e8f82 bd4bf28d 8c37c35c", "aaf3d8f1 de5640c2 32f5b169 b9c911e6", "e1992190 549f6ed5 696a2c05 6c315410"},
		},
	} {
		b, err := aes.NewCipher(unhex(tc.key))
		if err != nil {
			t.Fatal(err)
		}
		for i, n := range []int{0, 16, 40, 64} {
			want := unhex(tc.tags[i])
			if got := Sum(b, message[:n]); !bytes.Equal(got, want) {
				t.Errorf("%s, %d bytes: % x, want % x", tc.name, n, got, want)
			}
			if !Equal(b, message[:n], want[:8]) || Equal(b, message[:n], append([]byte{want[0] ^ 1}, want[1:8]...)) {
				t.Errorf("%s, %d bytes: Equal of a truncated tag", tc.name, n)
			}
		}
	}
}
