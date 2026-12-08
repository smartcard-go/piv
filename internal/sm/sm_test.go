package sm

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/smartcard-go/iso7816"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func span(from, to byte) []byte {
	var b []byte
	for c := from; c <= to; c++ {
		b = append(b, c)
	}
	return b
}

// exchange is the KDF's inputs of the vectors, computed apart from this
// code, with Python's hashlib.
func exchange(nonce []byte) *Exchange {
	return &Exchange{
		ClientID:  [8]byte{1, 2, 3, 4, 5, 6, 7, 8},
		Ephemeral: span(0x40, 0x7F),
		CardID:    [8]byte{0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18},
		Nonce:     nonce,
	}
}

const cs2Keys = "5f6e432683680ca4449c5a62d2f3351ed957ce58d493b27350a31685bfdb625e" +
	"a23e96b90b3ccccd3cfbaeb2d7a49ad8749b27fbe02bfe5a6517fbc136fbce88"

func TestDeriveKeys(t *testing.T) {
	for _, tc := range []struct {
		s    *Suite
		z    []byte
		x    *Exchange
		want string
	}{
		{CS2, span(0x00, 0x1F), exchange(span(0x20, 0x2F)), cs2Keys},
		{
			CS7, span(0x00, 0x2F), exchange(span(0x20, 0x37)),
			"ef9643f32056c4e90ceb76946eca1baade521b5196703e6982ab93ea56d363744fdbbd0fb9e687e37effbb2ea260b3a8" +
				"554c8888f6e37731af917e69ac056fc41175c36e94e9fe38073b5ca806ea2861564905186705697491b0c17b0a4a97af" +
				"43bc3cc5c32a7418b3e18d0b5038f47a40009d270e5b3f40b777cf270cc880c3",
		},
	} {
		t.Run(tc.s.Name, func(t *testing.T) {
			k := DeriveKeys(tc.s, tc.z, tc.x)
			got := bytes.Join([][]byte{k.Confirm, k.MAC, k.Enc, k.RMAC}, nil)
			if want := unhex(t, tc.want); !bytes.Equal(got, want) {
				t.Errorf("keys\n got %x\nwant %x", got, want)
			}
			for _, key := range [][]byte{k.Confirm, k.MAC, k.Enc, k.RMAC} {
				if len(key) != tc.s.KeyLength {
					t.Errorf("a key of %d bytes, not %d", len(key), tc.s.KeyLength)
				}
			}
		})
	}
}

func cs2(t *testing.T) Keys {
	t.Helper()
	b := unhex(t, cs2Keys)
	return Keys{Confirm: b[:16], MAC: b[16:32], Enc: b[32:48], RMAC: b[48:]}
}

func TestCryptogram(t *testing.T) {
	got, err := Cryptogram(cs2(t).Confirm, exchange(span(0x20, 0x2F)))
	if err != nil {
		t.Fatal(err)
	}
	if want := unhex(t, "4dff005336c3585a18af30307d05aa4d"); !bytes.Equal(got, want) {
		t.Errorf("cryptogram %x, want %x", got, want)
	}
}

// recorder answers each command with the next of its answers and keeps the
// commands.
type recorder struct {
	sent    [][]byte
	answers [][]byte
}

func (r *recorder) Transmit(_ context.Context, command []byte) ([]byte, error) {
	r.sent = append(r.sent, command)
	a := r.answers[0]
	r.answers = r.answers[1:]
	return a, nil
}

// TestSessionVector is a GET DATA under secure messaging and its answer, as
// Python's cryptography package wraps them.
func TestSessionVector(t *testing.T) {
	r := &recorder{answers: [][]byte{
		unhex(t, "8711016a576357397875e8ec8a29f2854b5888990290008e08a21b46f5190fefbf9000"),
	}}
	s, err := NewSession(r, cs2(t))
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Transmit(t.Context(), unhex(t, "00cb3fff055c035fc10200"))
	if err != nil {
		t.Fatal(err)
	}
	if want := unhex(t, "0ccb3fff20871101c268b9568a75838ddbb86e5dd9a98e969701008e08cb648e2299fb5aa800"); !bytes.Equal(r.sent[0], want) {
		t.Errorf("command\n got %x\nwant %x", r.sent[0], want)
	}
	if want := unhex(t, "53030102039000"); !bytes.Equal(got, want) {
		t.Errorf("answer %x, want %x", got, want)
	}
}

// card is a card behind a session: it undoes chaining, answers in 256-byte
// pieces, and echoes each command's data back with its status.
type card struct {
	s       *CardSession
	chained []byte
	pending []byte
	answer  func(iso7816.Command) ([]byte, iso7816.Status)
	gets    int
}

func (c *card) Transmit(_ context.Context, command []byte) ([]byte, error) {
	cmd, err := iso7816.ParseCommand(command)
	if err != nil {
		return nil, err
	}
	switch {
	case cmd.INS == 0xC0:
		c.gets++
		return c.piece(), nil
	case cmd.CLA == claSecureChaining:
		c.chained = append(c.chained, cmd.Data...)
		return []byte{0x90, 0x00}, nil
	}
	cmd.Data, c.chained = append(c.chained, cmd.Data...), nil
	plain, st := c.s.Open(cmd)
	if st != iso7816.StatusOK {
		return []byte{st.SW1(), st.SW2()}, nil
	}
	data, st := c.answer(plain)
	c.pending = c.s.Seal(data, st)
	return c.piece(), nil
}

func (c *card) piece() []byte {
	if len(c.pending) <= 256 {
		out := append(c.pending, 0x90, 0x00)
		c.pending = nil
		return out
	}
	out := append(bytes.Clone(c.pending[:256]), 0x61, byte(min(len(c.pending)-256, 256)))
	c.pending = c.pending[256:]
	return out
}

func pair(t *testing.T, answer func(iso7816.Command) ([]byte, iso7816.Status)) (*Session, *card) {
	t.Helper()
	cs, err := NewCardSession(cs2(t))
	if err != nil {
		t.Fatal(err)
	}
	c := &card{s: cs, answer: answer}
	s, err := NewSession(c, cs2(t))
	if err != nil {
		t.Fatal(err)
	}
	return s, c
}

func echo(cmd iso7816.Command) ([]byte, iso7816.Status) { return cmd.Data, iso7816.StatusOK }

func TestSessionRoundTrip(t *testing.T) {
	s, c := pair(t, echo)
	for _, n := range []int{0, 1, 15, 16, 17, 200, 239, 240, 600, 1500} {
		data := bytes.Repeat([]byte{byte(n)}, n)
		cmd, err := iso7816.Command{INS: 0xDB, P1: 0x3F, P2: 0xFF, Data: data, Ne: 65536}.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		got, err := s.Transmit(t.Context(), cmd)
		if err != nil {
			t.Fatalf("%d bytes: %v", n, err)
		}
		if want := append(bytes.Clone(data), 0x90, 0x00); !bytes.Equal(got, want) {
			t.Fatalf("%d bytes: answer of %d bytes, want %d", n, len(got), len(want))
		}
	}
	if c.gets == 0 {
		t.Error("no answer came in pieces")
	}
}

func TestSessionStatus(t *testing.T) {
	s, _ := pair(t, func(iso7816.Command) ([]byte, iso7816.Status) { return nil, 0x63C2 })
	got, err := s.Transmit(t.Context(), []byte{0x00, 0x20, 0x00, 0x80})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte{0x63, 0xC2}) {
		t.Errorf("answer %x, want 63C2", got)
	}
	if s.Err() != nil {
		t.Errorf("an error the card protected ended the session: %v", s.Err())
	}
}

// TestSessionEnds is the card refusing a command it cannot verify: the
// status comes back as the card gave it, and the session is over.
func TestSessionEnds(t *testing.T) {
	s, c := pair(t, echo)
	c.s.cmcv[0] ^= 1 // the card's MAC chaining value no longer agrees
	got, err := s.Transmit(t.Context(), []byte{0x00, 0xCB, 0x3F, 0xFF, 0x01, 0x00, 0x00})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte{0x69, 0x88}) {
		t.Errorf("answer %x, want 6988", got)
	}
	if _, err := s.Transmit(t.Context(), []byte{0x00, 0xCB, 0x3F, 0xFF}); !errors.Is(err, ErrSession) {
		t.Errorf("after: %v, want ErrSession", err)
	}
}

func TestSessionRejectsAnswer(t *testing.T) {
	s, c := pair(t, echo)
	c.s.rmcv[0] ^= 1 // the card's R-MAC chaining value no longer agrees
	if _, err := s.Transmit(t.Context(), []byte{0x00, 0xCB, 0x3F, 0xFF}); !errors.Is(err, ErrSession) {
		t.Errorf("%v, want ErrSession", err)
	}
}

func TestDecryptPadding(t *testing.T) {
	c, err := newCiphers(cs2(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 15, 16, 31} {
		enc := c.encrypt(bytes.Repeat([]byte{0x80}, n), first(), false)
		if want := 1 + (n/16+1)*16; len(enc) != want {
			t.Errorf("%d bytes encrypt to %d, want %d", n, len(enc), want)
		}
		if got, ok := c.decrypt(enc, first(), false); !ok || len(got) != n {
			t.Errorf("%d bytes decrypt to %d, %v", n, len(got), ok)
		}
		if got, ok := c.decrypt(enc, first(), true); ok && n > 0 && bytes.Equal(got, bytes.Repeat([]byte{0x80}, n)) {
			t.Errorf("%d bytes decrypt with the answer's IV", n)
		}
	}
}
