package sm

import (
	"crypto/subtle"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"
)

// CardSession is the card's side of a secure messaging session, §4.2, for
// package pivtest: it opens each command that comes under secure messaging,
// its chaining undone, and seals the answer.
type CardSession struct {
	c          ciphers
	n          counter
	cmcv, rmcv [blockSize]byte
}

// NewCardSession is the card's side of a session with keys.
func NewCardSession(keys Keys) (*CardSession, error) {
	c, err := newCiphers(keys)
	if err != nil {
		return nil, err
	}
	return &CardSession{c: c, n: first()}, nil
}

// Open checks the C-MAC of cmd, a whole command of class 0C, and decrypts its
// data: the command in the clear, of class 00, or the status of §4.2.7 to
// answer with, after which the session is over.
func (s *CardSession) Open(cmd iso7816.Command) (iso7816.Command, iso7816.Status) {
	objects, err := split(cmd.Data)
	if err != nil {
		return cmd, iso7816.ErrSecureMessagingIncorrect
	}
	mac, ok := objects[tagMAC]
	if !ok {
		return cmd, iso7816.ErrSecureMessagingMissing
	}
	enc, encOK := objects[tagEncrypted]
	le, leOK := objects[tagLe]
	if len(objects) != 1+b2i(encOK)+b2i(leOK) || len(mac.value) != macLength {
		return cmd, iso7816.ErrSecureMessagingIncorrect
	}
	body := cmd.Data[:len(cmd.Data)-len(mac.raw)] // 87 and 97, as they came
	tag := s.c.commandMAC(s.cmcv, cmd.INS, cmd.P1, cmd.P2, body)
	if subtle.ConstantTimeCompare(tag[:macLength], mac.value) != 1 {
		return cmd, iso7816.ErrSecureMessagingIncorrect
	}
	s.cmcv = tag
	plain := iso7816.Command{INS: cmd.INS, P1: cmd.P1, P2: cmd.P2}
	if encOK {
		if plain.Data, ok = s.c.decrypt(enc.value, s.n, false); !ok {
			return cmd, iso7816.ErrSecureMessagingIncorrect
		}
	}
	if leOK {
		if len(le.value) != 1 {
			return cmd, iso7816.ErrSecureMessagingIncorrect
		}
		plain.Ne = 256
	}
	return plain, iso7816.StatusOK
}

// Seal is the secure messaging data field of the answer to the command Open
// last opened: data encrypted, the status word, and the R-MAC. The card sends
// it with 9000.
func (s *CardSession) Seal(data []byte, sw iso7816.Status) []byte {
	var enc []byte
	if len(data) > 0 {
		enc = tlv.Append(nil, tagEncrypted, s.c.encrypt(data, s.n, true))
	}
	status := tlv.Append(nil, tagStatus, []byte{sw.SW1(), sw.SW2()})
	tag := s.c.responseMAC(s.rmcv, enc, status)
	s.rmcv = tag
	s.n.increment()
	enc = append(enc, status...)
	return tlv.Append(enc, tagMAC, tag[:macLength])
}
