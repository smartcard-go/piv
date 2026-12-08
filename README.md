# piv

[![ci](https://github.com/smartcard-go/piv/actions/workflows/ci.yaml/badge.svg)](https://github.com/smartcard-go/piv/actions/workflows/ci.yaml)
[![Go Reference](https://pkg.go.dev/badge/github.com/smartcard-go/piv.svg)](https://pkg.go.dev/github.com/smartcard-go/piv)

The PIV card application of [NIST SP 800-73](https://csrc.nist.gov/pubs/sp/800/73/pt1/5/final)
for Go: what the standard defines, as it defines it, on any PIV card. No cgo.

```go
import "github.com/smartcard-go/piv"
```

It talks to the card through [`iso7816`](https://github.com/smartcard-go/iso7816),
over any transport: a [`pcsc`](https://github.com/smartcard-go/pcsc)
transaction, or anything else that sends a command and returns the answer. It
needs Go 1.27, for generic methods.

> **Status:** version 0. This release reads what the card gives without the
> PIN, and verifies, changes and unblocks the PINs; keys and the management
> key come next.

## Use

### Read a certificate

```go
cert, err := conn.Do(ctx, func(tx *pcsc.Tx) (*x509.Certificate, error) {
	card, err := piv.Select(ctx, tx)
	if err != nil {
		return nil, err
	}
	return card.Certificate(ctx, piv.SlotAuthentication)
})
```

Keep every call on a `Card` inside the transaction it was selected in, so that
no other application changes the card between them. A slot without a
certificate is `iso7816.ErrFileNotFound`, as the card answers; a compressed
certificate (CertInfo's compression bit) is inflated.

### Every certificate on the card

```go
for sc, err := range card.Certificates(ctx) {
	if err != nil { … }
	fmt.Println(sc.Slot, sc.Certificate.Subject) // 9A (PIV authentication) CN=…
}
```

The four PIV slots come first, then the twenty retired key management slots.
A slot is also text: `9a`, `authentication`, `retired-3`.

### What the card says about itself

```go
app := card.Application()   // the template SELECT answers with
fmt.Println(app.Version)    // 1.0
fmt.Println(app.Algorithms) // those it lists, if any: [RSA 2048 ECC P-256]

d, err := card.Discovery(ctx)  // which PINs, and which comes first
ch, err := card.CHUID(ctx)     // the card's UUID, FASC-N and expiry date
```

### The PIN

```go
pin := []byte("123456")
defer clear(pin)

ref, err := card.PrimaryPIN(ctx) // the Global PIN, where Discovery puts it first
err = card.Verify(ctx, ref, pin)
if s, ok := errors.AsType[iso7816.Status](err); ok {
	if n, wrong := s.RetriesLeft(); wrong {
		fmt.Println(n, "tries left") // 0 is blocked: iso7816.ErrAuthenticationBlocked
	}
}

st, err := card.VerificationStatus(ctx, piv.ApplicationPIN)  // verified, or the tries left
err = card.ChangeReferenceData(ctx, piv.ApplicationPIN, pin, newPIN)
err = card.ResetRetryCounter(ctx, puk, newPIN)               // unblock with the PUK
err = card.ResetSecurityStatus(ctx, piv.ApplicationPIN)      // forget the PIN
```

A PIN is 6 to 8 digits, which `Verify` pads with `FF`; a PUK is any 8 bytes.
What breaks SP 800-73-5 §2.4.3 is `piv.ErrReferenceData`, and never reaches
the card. The padded copy is cleared once sent; the caller's value is theirs
to clear.

### Any data object

`Read` is a generic method: it reads one of SP 800-73-5's data objects with
GET DATA and returns what your parse function makes of its value.

```go
history, err := card.Read(ctx, piv.ObjectKeyHistory, func(value []byte) (int, error) {
	n, ok := tlv.Find(value, 0xC1) // keys on the card with off-card certificates
	if !ok {
		return 0, errors.New("no count")
	}
	return int(n[0]), nil
})
```

### Test without a card

Package `pivtest` is a PIV card in memory:

```go
card := pivtest.NewCard()
card.SetCertificate(piv.SlotAuthentication, cert)
card.SetCHUID(piv.CHUID{CardUUID: id, Expiry: expiry})

c, err := piv.Select(ctx, card) // as a Transmitter

svc := pcsctest.Use(t)          // or behind pcsc's own fake
svc.AddReader("Reader 0", &pcsctest.Card{Respond: card.Respond})
```

It answers in 256-byte pieces with `61XX` and takes chained commands, so code
tested against it meets what a card's long answers look like.

## The `piv` command

```
go install github.com/smartcard-go/piv/cmd/piv@latest
```

```
piv list                 # the readers, and the PIV application in each
piv info                 # version, PINs, CHUID and certificates
piv cert authentication  # the certificate in a slot, as PEM
piv pin status           # whether each PIN is verified, and the tries left
piv pin verify           # present the PIN
piv pin change           # change it, given the current one
piv pin unblock          # set a new one with the PUK
piv puk change           # change the PUK
```

A PIN is asked for without echo, the new one twice. For scripts, set
`PIV_PIN`, `PIV_NEW_PIN`, `PIV_PUK` and `PIV_NEW_PUK` instead. `--global` or
`--application` chooses the PIN where the card has both; otherwise it is the
one the Discovery Object puts first.

With no `--reader`, it uses the first reader whose card has a PIV application.

## Layout

```
*.go           package piv: SELECT, data objects, certificates, CHUID, Discovery, PINs
pivtest        a PIV card in memory
cmd/piv        the command
tools          the code-generation, license and release tools, with a go.mod of their own
```

This repository follows SP 800-73 and nothing else. What a card's maker adds
to the standard belongs in a repository of its own, built on this one.

## Development

```
make generate   # the Algorithm names, with enumer
make vet        # go vet, for each platform
make test       # go test -race
make fuzz       # fuzz each parser of what a card sends back; FUZZTIME=10m for longer
make lint       # golangci-lint
make tidy       # go mod tidy, for the module and for the tools
make release    # tag the next version on main and push it; BUMP=minor to choose
```
