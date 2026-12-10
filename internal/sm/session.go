package sm

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"sync"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"
)

// ErrSession is a secure messaging session that has ended: the card answered
// with an error of secure messaging, §4.2.7, or with an answer that does not
// verify, and §4.3 has the keys destroyed. A new session takes key
// establishment again.
var ErrSession = errors.New("the secure messaging session has ended")

// Session is the client's side of a secure messaging session, §4.2: an
// iso7816.Transmitter that sends each command it is given under secure
// messaging, over the transmitter below it, and gives back the card's answer
// in the clear. Give it whole commands, not chained or answered in pieces, so
// over an iso7816.Channel made with WithExtendedLength: it chains them and
// collects their answers itself. It is safe for concurrent use; commands go
// one at a time.
type Session struct {
	mu         sync.Mutex
	t          iso7816.Transmitter
	c          ciphers
	n          counter
	cmcv, rmcv [blockSize]byte
	err        error // why the session ended
}

// NewSession is a session over t with keys, from key establishment, whose
// key confirmation key the caller has used and destroyed.
func NewSession(t iso7816.Transmitter, keys Keys) (*Session, error) {
	c, err := newCiphers(keys)
	if err != nil {
		return nil, err
	}
	return &Session{t: t, c: c, n: first()}, nil
}

// Err is why the session ended, or nil while it lasts.
func (s *Session) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// end destroys the keys, §4.3.
func (s *Session) end(err error) error {
	s.err = fmt.Errorf("%w: %w", ErrSession, err)
	s.c = ciphers{}
	return s.err
}

// Transmit sends command under secure messaging and returns the answer in
// the clear: its data, then the status word the card protected. An error of
// secure messaging, §4.2.7, comes back as the card answered it, two bytes,
// and ends the session.
func (s *Session) Transmit(ctx context.Context, command []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	cmd, err := iso7816.ParseCommand(command)
	if err != nil {
		return nil, err
	}
	if cmd.CLA != 0 {
		return nil, fmt.Errorf("a command of class %02X under secure messaging, which takes class 00", cmd.CLA)
	}

	// §4.2.2 to §4.2.4: encrypt the data, MAC the whole, then fragment.
	n := s.n
	var body []byte
	if len(cmd.Data) > 0 {
		body = tlv.Append(body, tagEncrypted, s.c.encrypt(cmd.Data, n, false))
	}
	if cmd.Ne > 0 {
		body = tlv.Append(body, tagLe, []byte{0x00})
	}
	mac := s.c.commandMAC(s.cmcv, cmd.INS, cmd.P1, cmd.P2, body)
	s.cmcv = mac
	body = tlv.Append(body, tagMAC, mac[:macLength])

	answer, st, err := s.send(ctx, cmd, body)
	s.n.increment() // once a command: not its pieces of class 1C, nor GET RESPONSE
	if err != nil {
		return nil, s.end(err) // the counters no longer agree
	}
	if st != iso7816.StatusOK {
		_ = s.end(fmt.Errorf("the card answered: %w", st))
		return []byte{st.SW1(), st.SW2()}, nil
	}
	return s.open(answer, n)
}

// send sends the secure messaging data field body, in 255-byte pieces of
// class 1C and a last of class 0C, collects the answer with GET RESPONSE,
// and returns its data, the secure messaging data objects, and the
// processing status.
func (s *Session) send(ctx context.Context, cmd iso7816.Command, body []byte) ([]byte, iso7816.Status, error) {
	const piece = 255
	for len(body) > piece {
		r, err := s.transmit(ctx, iso7816.Command{CLA: claSecureChaining, INS: cmd.INS, P1: cmd.P1, P2: cmd.P2, Data: body[:piece]})
		if err != nil {
			return nil, 0, err
		}
		if r.Status != iso7816.StatusOK {
			return nil, r.Status, nil
		}
		body = body[piece:]
	}
	const maxGetResponses = 256
	r, err := s.transmit(ctx, iso7816.Command{CLA: claSecure, INS: cmd.INS, P1: cmd.P1, P2: cmd.P2, Data: body, Ne: 256})
	var data []byte
	for i := 0; err == nil; i++ {
		data = append(data, r.Data...)
		more, ok := r.Status.MoreData()
		if !ok {
			return data, r.Status, nil
		}
		if i >= maxGetResponses {
			return nil, 0, fmt.Errorf("secure messaging answer exceeded %d GET RESPONSEs", maxGetResponses)
		}
		r, err = s.transmit(ctx, iso7816.GetResponse(0x00, more))
	}
	return nil, 0, err
}

func (s *Session) transmit(ctx context.Context, cmd iso7816.Command) (iso7816.Response, error) {
	b, err := cmd.MarshalBinary()
	if err != nil {
		return iso7816.Response{}, err
	}
	answer, err := s.t.Transmit(ctx, b)
	if err != nil {
		return iso7816.Response{}, err
	}
	return iso7816.ParseResponse(answer)
}

// open checks the answer's R-MAC and decrypts its data, §4.2.5 and §4.2.6,
// and returns the data and the status word the card protected.
func (s *Session) open(answer []byte, n counter) ([]byte, error) {
	objects, err := split(answer)
	if err != nil {
		return nil, s.end(err)
	}
	enc, encOK := objects[tagEncrypted]
	sw, swOK := objects[tagStatus]
	mac, macOK := objects[tagMAC]
	if !swOK || !macOK || len(objects) != 2+b2i(encOK) {
		return nil, s.end(errors.New("the answer's data objects are not 87, 99 and 8E"))
	}
	tag := s.c.responseMAC(s.rmcv, enc.raw, sw.raw)
	if len(mac.value) != macLength || subtle.ConstantTimeCompare(tag[:macLength], mac.value) != 1 {
		return nil, s.end(errors.New("the answer's R-MAC does not verify"))
	}
	s.rmcv = tag
	if len(sw.value) != 2 {
		return nil, s.end(errors.New("a status word (99) not of 2 bytes"))
	}
	var data []byte //nolint:prealloc // nil where the answer has no data
	if encOK {
		var ok bool
		if data, ok = s.c.decrypt(enc.value, n, true); !ok {
			return nil, s.end(errors.New("the answer's data does not decrypt"))
		}
	}
	return append(data, sw.value...), nil
}
