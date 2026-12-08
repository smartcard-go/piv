// Package cmac is the CMAC mode of a block cipher, SP 800-38B (RFC 4493 for
// AES-128): the message authentication code that PIV secure messaging uses,
// SP 800-73-5 part 2 §4.1.7 and §4.2.3. The standard library has none.
package cmac

import (
	"crypto/cipher"
	"crypto/subtle"
)

// Sum is the CMAC of msg under b, a block cipher of 16-byte blocks: the
// full tag, as SP 800-38B §6.2 makes it.
func Sum(b cipher.Block, msg []byte) []byte {
	n := b.BlockSize()
	k1, k2 := subkeys(b)

	// The last block is whole and XORed with K1, or padded with 10...0 and
	// XORed with K2, §6.2 steps 3 and 4.
	blocks := max((len(msg)+n-1)/n, 1)
	last := make([]byte, n)
	tail := msg[(blocks-1)*n:]
	if len(tail) == n {
		subtle.XORBytes(last, tail, k1)
	} else {
		copy(last, tail)
		last[len(tail)] = 0x80
		subtle.XORBytes(last, last, k2)
	}

	c := make([]byte, n)
	for i := range blocks - 1 {
		subtle.XORBytes(c, c, msg[i*n:(i+1)*n])
		b.Encrypt(c, c)
	}
	subtle.XORBytes(c, c, last)
	b.Encrypt(c, c)
	return c
}

// Equal reports, in constant time, whether tag is the leading bytes of
// CMAC(b, msg), as a truncated tag is compared, §6.3.
func Equal(b cipher.Block, msg, tag []byte) bool {
	full := Sum(b, msg)
	return len(tag) > 0 && len(tag) <= len(full) && subtle.ConstantTimeCompare(full[:len(tag)], tag) == 1
}

// subkeys are K1 and K2, §6.1: L = CIPH(0), each doubled in GF(2^128).
func subkeys(b cipher.Block) (k1, k2 []byte) {
	l := make([]byte, b.BlockSize())
	b.Encrypt(l, l)
	k1 = double(l)
	return k1, double(k1)
}

// rb is the constant of §5.3 for 128-bit blocks.
const rb = 0x87

// double is x·u in GF(2^128): a shift left by one bit, XORed with Rb where
// the bit shifted out was 1, in constant time.
func double(x []byte) []byte {
	out := make([]byte, len(x))
	var carry byte
	for i := len(x) - 1; i >= 0; i-- {
		out[i] = x[i]<<1 | carry
		carry = x[i] >> 7
	}
	out[len(out)-1] ^= rb & -carry // carry is 0 or 1: -carry is 00 or FF
	return out
}
