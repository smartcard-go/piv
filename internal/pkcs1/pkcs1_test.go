package pkcs1

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"testing"
)

// unpadSimply is EME-PKCS1-v1_5 decoding as RFC 8017 §7.2.2 reads, without a
// care for time: what the constant-time one must agree with.
func unpadSimply(em []byte) ([]byte, bool) {
	if len(em) < 11 || em[0] != 0x00 || em[1] != 0x02 {
		return nil, false
	}
	i := bytes.IndexByte(em[2:], 0x00)
	if i < 8 {
		return nil, false
	}
	return em[2+i+1:], true
}

func TestUnpadPKCS1v15(t *testing.T) {
	ps := bytes.Repeat([]byte{0x5A}, 8)
	for name, tc := range map[string]struct {
		em   []byte
		want string
		ok   bool
	}{
		"a message":          {append(append([]byte{0x00, 0x02}, ps...), append([]byte{0x00}, "msg"...)...), "msg", true},
		"an empty message":   {append(append([]byte{0x00, 0x02}, ps...), 0x00), "", true},
		"7 bytes of padding": {append(append([]byte{0x00, 0x02}, ps[:7]...), append([]byte{0x00}, "msg!"...)...), "", false},
		"block type 1":       {append(append([]byte{0x00, 0x01}, ps...), append([]byte{0x00}, "msg"...)...), "", false},
		"a first byte":       {append(append([]byte{0x01, 0x02}, ps...), append([]byte{0x00}, "msg"...)...), "", false},
		"no end of padding":  {append([]byte{0x00, 0x02}, bytes.Repeat([]byte{0x5A}, 20)...), "", false},
		"too short for any":  {[]byte{0x00, 0x02, 0x00}, "", false},
		"a 0 in the padding": {append(append([]byte{0x00, 0x02, 0x11, 0x00}, ps...), append([]byte{0x00}, "msg"...)...), "", false},
	} {
		got, err := DecodeEncryption(tc.em)
		if tc.ok != (err == nil) || string(got) != tc.want {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
}

func FuzzUnpadPKCS1v15(f *testing.F) {
	f.Add([]byte{0x00, 0x02, 1, 2, 3, 4, 5, 6, 7, 8, 0x00, 'm'})
	f.Add([]byte{0x00, 0x02, 1, 2, 3, 4, 5, 6, 7, 0x00, 'm'})
	f.Fuzz(func(t *testing.T, em []byte) {
		got, err := DecodeEncryption(em)
		want, ok := unpadSimply(em)
		if ok != (err == nil) || !bytes.Equal(got, want) {
			t.Errorf("% X: %q, %v; want %q, %v", em, got, err, want, ok)
		}
	})
}

func FuzzDecryptOAEP(f *testing.F) {
	f.Add(make([]byte, 256))
	f.Fuzz(func(t *testing.T, em []byte) {
		_, err := DecodeOAEP(em, crypto.SHA256, crypto.SHA256, nil)
		if err != nil && err != rsa.ErrDecryption { //nolint:errorlint // it is that error, unwrapped
			t.Errorf("% X: %v", em, err)
		}
	})
}

// The DigestInfo is RFC 8017 §9.2 note 1's for SHA-256, byte for byte.
func TestEMSAPKCS1v15(t *testing.T) {
	digest := bytes.Repeat([]byte{0xAB}, 32)
	em, err := EncodeSignature(crypto.SHA256, digest, 64)
	if err != nil {
		t.Fatal(err)
	}
	prefix := []byte{0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20}
	want := append(append([]byte{0x00, 0x01}, bytes.Repeat([]byte{0xFF}, 64-3-len(prefix)-32)...), 0x00)
	want = append(append(want, prefix...), digest...)
	if !bytes.Equal(em, want) {
		t.Errorf("\n got % X\nwant % X", em, want)
	}
	if _, err := EncodeSignature(crypto.SHA1, digest[:20], 64); err == nil {
		t.Error("SHA-1, which SP 800-131A disallows for signing, was taken")
	}
}
