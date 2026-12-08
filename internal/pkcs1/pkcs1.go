// Package pkcs1 is RSA's padding, RFC 8017: what crypto/rsa does inside and
// does not export, needed where a card applies the bare private key.
//
// Each function is a step of RFC 8017, named after it. Where padding is taken
// off, it is in constant time: neither what a failure says nor how long it
// takes tells where the padding broke.
package pkcs1

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"hash"

	// The hashes a signature or OAEP may name, registered with crypto.
	_ "crypto/sha256"
	_ "crypto/sha3"
	_ "crypto/sha512"
)

// The bytes EME-PKCS1-v1_5 and EMSA-PKCS1-v1_5 lay out, RFC 8017 §7.2.1 and
// §9.2.
const (
	leadingZero    = 0x00 // every encoded message starts with it, so it is below the modulus
	blockSignature = 0x01 // EMSA-PKCS1-v1_5: padded with FF
	blockEncrypt   = 0x02 // EME-PKCS1-v1_5: padded with random bytes that are not 0
	signaturePad   = 0xFF
	separator      = 0x00 // ends the padding

	// minPadding is the fewest padding bytes, RFC 8017 §7.2.1 and §9.2.
	minPadding = 8
	// overhead is a PKCS #1 v1.5 block's bytes besides the message: 00, the
	// block type, 8 bytes of padding and the separator.
	overhead = 3 + minPadding

	pssTrailer  = 0xBC // EMSA-PSS: the last byte
	pssMarker   = 0x01 // EMSA-PSS and EME-OAEP: ends the zeros before the salt or message
	pssZeros    = 8    // EMSA-PSS: M' starts with eight 00 bytes
	mgf1Counter = 4    // MGF1's counter, RFC 8017 §B.2.1: four bytes
)

// hashOIDs are the object identifiers a DigestInfo names each hash by, NIST's
// under 2.16.840.1.101.3.4.2. SHA-1 and MD5 are not among them: SP 800-131A
// disallows them for signing.
var hashOIDs = map[crypto.Hash]asn1.ObjectIdentifier{
	crypto.SHA256:     {2, 16, 840, 1, 101, 3, 4, 2, 1},
	crypto.SHA384:     {2, 16, 840, 1, 101, 3, 4, 2, 2},
	crypto.SHA512:     {2, 16, 840, 1, 101, 3, 4, 2, 3},
	crypto.SHA224:     {2, 16, 840, 1, 101, 3, 4, 2, 4},
	crypto.SHA512_224: {2, 16, 840, 1, 101, 3, 4, 2, 5},
	crypto.SHA512_256: {2, 16, 840, 1, 101, 3, 4, 2, 6},
	crypto.SHA3_224:   {2, 16, 840, 1, 101, 3, 4, 2, 7},
	crypto.SHA3_256:   {2, 16, 840, 1, 101, 3, 4, 2, 8},
	crypto.SHA3_384:   {2, 16, 840, 1, 101, 3, 4, 2, 9},
	crypto.SHA3_512:   {2, 16, 840, 1, 101, 3, 4, 2, 10},
}

// Signs reports whether h is a hash this package signs with.
func Signs(h crypto.Hash) bool {
	_, ok := hashOIDs[h]
	return ok && h.Available()
}

// digestInfo is RFC 8017 §9.2's DigestInfo: the hash and the digest.
type digestInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	Digest    []byte
}

// EncodeSignature is EMSA-PKCS1-v1_5-ENCODE, RFC 8017 §9.2, of digest into k
// bytes: 00 01 FF… 00 and T, where T is the digest in a DigestInfo naming h,
// or the digest as it is where h is 0.
func EncodeSignature(h crypto.Hash, digest []byte, k int) ([]byte, error) {
	t := digest
	if h != 0 {
		oid, ok := hashOIDs[h]
		if !ok {
			return nil, fmt.Errorf("PKCS #1 v1.5 with %v, which this package does not sign with", h)
		}
		var err error
		t, err = asn1.Marshal(digestInfo{
			Algorithm: pkix.AlgorithmIdentifier{Algorithm: oid, Parameters: asn1.NullRawValue},
			Digest:    digest,
		})
		if err != nil {
			return nil, err
		}
	}
	if k < len(t)+overhead {
		return nil, errors.New("the key is too short for the digest")
	}
	em := make([]byte, k)
	em[0], em[1] = leadingZero, blockSignature
	ps := em[2 : k-len(t)-1]
	for i := range ps {
		ps[i] = signaturePad
	}
	em[k-len(t)-1] = separator
	copy(em[k-len(t):], t)
	return em, nil
}

// EncodePSS is EMSA-PSS-ENCODE, RFC 8017 §9.1.1, of digest, a hash by h, into
// emBits bits, with MGF1 over h and a random salt of saltLen bytes.
func EncodePSS(h crypto.Hash, digest []byte, emBits, saltLen int) ([]byte, error) {
	if !Signs(h) {
		return nil, fmt.Errorf("PSS with %v, which this package does not sign with", h)
	}
	hLen := h.Size()
	emLen := (emBits + 7) / 8
	if emLen < hLen+saltLen+2 {
		return nil, errors.New("the key is too short for the digest and salt")
	}

	salt := make([]byte, saltLen)
	_, _ = rand.Read(salt)

	// H = Hash(M'), where M' = 00×8 ‖ mHash ‖ salt
	mPrime := h.New()
	mPrime.Write(make([]byte, pssZeros))
	mPrime.Write(digest)
	mPrime.Write(salt)
	sum := mPrime.Sum(nil)

	// EM = maskedDB ‖ H ‖ BC, where DB = PS ‖ 01 ‖ salt
	em := make([]byte, emLen)
	db := em[:emLen-hLen-1]
	db[len(db)-saltLen-1] = pssMarker
	copy(db[len(db)-saltLen:], salt)
	mgf1XOR(db, h.New(), sum)
	db[0] &= 0xFF >> (8*emLen - emBits) // the bits above emBits are 0
	copy(em[emLen-hLen-1:], sum)
	em[emLen-1] = pssTrailer
	return em, nil
}

// mgf1XOR XORs out with MGF1, RFC 8017 §B.2.1, of seed over h.
func mgf1XOR(out []byte, h hash.Hash, seed []byte) {
	var counter [mgf1Counter]byte
	var digest []byte
	for done := 0; done < len(out); {
		h.Reset()
		h.Write(seed)
		h.Write(counter[:])
		digest = h.Sum(digest[:0])
		done += subtle.XORBytes(out[done:], out[done:], digest)
		for i := len(counter) - 1; i >= 0; i-- {
			counter[i]++
			if counter[i] != 0 {
				break
			}
		}
	}
	clear(digest)
}

// checkEncryption checks em against EME-PKCS1-v1_5, RFC 8017 §7.2.2 step 3,
// in constant time: 00 02, at least 8 bytes that are not 0, then 00 and the
// message. valid is 1 if em is so, and index where the message starts.
func checkEncryption(em []byte) (valid, index int) {
	if len(em) < overhead {
		return 0, 0
	}
	first := subtle.ConstantTimeByteEq(em[0], leadingZero)
	second := subtle.ConstantTimeByteEq(em[1], blockEncrypt)

	looking := 1 // for the separator
	for i := 2; i < len(em); i++ {
		isSeparator := subtle.ConstantTimeByteEq(em[i], separator)
		index = subtle.ConstantTimeSelect(looking&isSeparator, i, index)
		looking = subtle.ConstantTimeSelect(isSeparator, 0, looking)
	}
	enough := subtle.ConstantTimeLessOrEq(2+minPadding, index)

	valid = first & second & (looking ^ 1) & enough
	index = subtle.ConstantTimeSelect(valid, index+1, 0)
	return valid, index
}

// DecodeEncryption is EME-PKCS1-v1_5 decoding, RFC 8017 §7.2.2 step 3: the
// message in em, or rsa.ErrDecryption.
func DecodeEncryption(em []byte) ([]byte, error) {
	valid, index := checkEncryption(em)
	if valid == 0 {
		return nil, rsa.ErrDecryption
	}
	return append([]byte(nil), em[index:]...), nil
}

// DecodeSessionKey is the message in em where it is well padded and n bytes
// long, and otherwise n random bytes, which cannot be told apart from the
// outside: rsa.DecryptPKCS1v15SessionKey's defence against Bleichenbacher.
func DecodeSessionKey(em []byte, n int) ([]byte, error) {
	if len(em) < n+overhead {
		return nil, rsa.ErrDecryption
	}
	key := make([]byte, n)
	_, _ = rand.Read(key)
	valid, index := checkEncryption(em)
	valid &= subtle.ConstantTimeEq(int32(len(em)-index), int32(n)) //nolint:gosec // both are below the modulus's size
	subtle.ConstantTimeCopy(valid, key, em[len(em)-n:])
	return key, nil
}

// DecodeOAEP is EME-OAEP decoding, RFC 8017 §7.1.2 step 3, of em, with h for
// the label and mgfHash for MGF1: the message, or rsa.ErrDecryption.
func DecodeOAEP(em []byte, h, mgfHash crypto.Hash, label []byte) ([]byte, error) {
	if !h.Available() || !mgfHash.Available() {
		return nil, fmt.Errorf("OAEP with %v and MGF1 over %v, which are not linked in", h, mgfHash)
	}
	hLen := h.Size()
	if len(em) < 2*hLen+2 {
		return nil, rsa.ErrDecryption
	}
	lh := h.New()
	lh.Write(label)
	lHash := lh.Sum(nil)

	// EM = Y ‖ maskedSeed ‖ maskedDB
	seed := append([]byte(nil), em[1:1+hLen]...)
	db := append([]byte(nil), em[1+hLen:]...)
	defer clear(seed)
	defer clear(db)
	mgf1XOR(seed, mgfHash.New(), db)
	mgf1XOR(db, mgfHash.New(), seed)

	first := subtle.ConstantTimeByteEq(em[0], leadingZero)
	labelled := subtle.ConstantTimeCompare(lHash, db[:hLen])

	// DB = lHash' ‖ PS ‖ 01 ‖ M, where PS is zeros
	rest := db[hLen:]
	looking, index, invalid := 1, 0, 0
	for i := range rest {
		zero := subtle.ConstantTimeByteEq(rest[i], 0x00)
		marker := subtle.ConstantTimeByteEq(rest[i], pssMarker)
		index = subtle.ConstantTimeSelect(looking&marker, i, index)
		looking = subtle.ConstantTimeSelect(marker, 0, looking)
		invalid = subtle.ConstantTimeSelect(looking&(zero^1), 1, invalid)
	}
	if first&labelled&(invalid^1)&(looking^1) != 1 {
		return nil, rsa.ErrDecryption
	}
	return append([]byte(nil), rest[index+1:]...), nil
}
