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

> **Status:** version 0. It covers SP 800-73-5 parts 1 and 2: every data
> object, typed and checked; the PINs, the PUK, the pairing code and on-card
> comparison; the administrator; the keys, generated and used; the issuer's
> signatures; and secure messaging with the virtual contact interface. The API
> may still change.

## Use

### Reach a card

Everything goes through one interface, `piv.Transport`: a way to a card that
holds it for one transaction. A PC/SC reader's connection is one, a card in
memory (`pivtest.Card`) is another, and so is anything else that carries
commands to a card, across a relay or a network.

```go
type Transport[T piv.Transmitter] interface {
	Transact(ctx context.Context, fn func(T) error) error
}
```

`piv.Do` runs work in one transaction, with the PIV application selected:

```go
cert, err := piv.Do(ctx, t, func(card *piv.Card) (*x509.Certificate, error) {
	return card.Certificate(ctx, piv.SlotAuthentication)
})
```

Keep everything that must happen together in one `Do`: no other program
reaches the card between its steps, and a PIN verified in it stays verified
for them. The `Card` is good only inside it, and is not safe for concurrent
use. A slot without a certificate is `piv.ErrNotFound`, as the card answers; a
compressed certificate (CertInfo's compression bit) is inflated.

Over PC/SC, until package `pcsc`'s connection has a `Transact` of its own, a
few lines make one a Transport; shared by default, or
`pcsc.WithShareMode(pcsc.Exclusive)` to keep other programs out:

```go
type reader struct{ conn *pcsc.Conn }

func (r reader) Transact(ctx context.Context, fn func(*pcsc.Tx) error) error {
	_, err := r.conn.Do(ctx, func(tx *pcsc.Tx) (struct{}, error) { return struct{}{}, fn(tx) })
	return err
}
```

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
err = card.VerifyPIN(ctx, ref, pin)
if st, ok := piv.VerificationStatusOf(err); ok {
	fmt.Println(st.Retries, "tries left, blocked:", st.Blocked) // or errors.Is(err, piv.ErrBlocked)
}

st, err := card.VerificationStatus(ctx, piv.ApplicationPIN) // verified, or the tries left
err = card.ChangePIN(ctx, piv.ApplicationPIN, pin, newPIN)
err = card.ChangePUK(ctx, puk, newPUK)
err = card.UnblockPIN(ctx, puk, newPIN)                     // with the PUK
err = card.ResetSecurityStatus(ctx, piv.ApplicationPIN)     // forget the PIN
```

A PIN is 6 to 8 digits, which `VerifyPIN` pads with `FF`; a PUK is any 8 bytes.
What breaks SP 800-73-5 §2.4.3 is `piv.ErrReferenceData`, and never reaches
the card. The padded copy is cleared once sent; the caller's value is theirs
to clear.

### Keys

SP 800-73 has no command that reads a key's public key, so it comes from the
slot's certificate, or from the caller:

```go
key, err := card.Key(ctx, piv.SlotSignature)       // from the slot's certificate
key, err = card.KeyFor(piv.SlotKeyManagement, pub) // from wherever you keep it

ask := func(ctx context.Context, ref piv.Reference) ([]byte, error) { … } // a piv.PINPrompt
card.SetPINPrompt(ask) // asked only when the card wants the PIN

sig, err := key.Sign(ctx, digest, crypto.SHA256)                  // ECDSA, or RSA PKCS #1 v1.5
sig, err = key.Sign(ctx, digest, &rsa.PSSOptions{Hash: crypto.SHA256})
pt, err := key.Decrypt(ctx, ciphertext, &rsa.OAEPOptions{Hash: crypto.SHA256})
z, err := key.ECDH(ctx, peer)                                     // SP 800-56A's Z

```

A `Key` is good for the transaction it came from. A key for as long as the
program runs is `piv.NewSigner` (9A, 9C, 9E) or `piv.NewDecrypter` (9D and the
retired slots): each operation is a transaction of its own, so the card is
free for other programs between them, and goroutines may share one.

```go
s, err := piv.NewSigner(ctx, t, piv.SlotAuthentication, nil, piv.WithPIN(ask)) // nil: read the certificate once
defer s.Close()
tlsCert := tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: s}

d, err := piv.NewDecrypter(ctx, t, piv.SlotKeyManagement, pub, piv.WithPIN(ask)) // no card needed until it is used
defer d.Close()
opCtx, cancel := context.WithTimeout(ctx, 30*time.Second) // this decryption alone
defer cancel()
pt, err := d.DecryptContext(opCtx, ciphertext, &rsa.OAEPOptions{Hash: crypto.SHA256})
```

The context passed to `NewSigner` or `NewDecrypter` bounds only setup (reading
the slot's certificate when `public` is nil). Call `Close`, at shutdown say, to
end a key's life: any operation under way gives up, whether waiting for the
card, for the PIN or for the card's work, and later ones fail with
`piv.ErrClosed`. `SignContext`, `DecryptContext`, and `ECDH` are bounded by
their own context as well, and the PIN prompt is handed the operation's context
so it can give up with it.

The PIN is asked for only when the card refuses without it, so once for a key
whose PIN stays verified, and again only where another program reset the
card. Inside one transaction, `key.Signer(ctx)` is the `Key` as a
`crypto.MessageSigner`.

Each slot does what SP 800-73-5 §3.2.4 gives it: 9A, 9C and 9E sign; 9D and
the retired 82 to 95 decrypt and agree. Every signature is checked against
the public key before it is returned. RSA's padding is made and taken off
here, in constant time, since the card applies the bare key; a PSS salt is at
most the hash's size, as FIPS 186-5 has it.

`card.Authenticate(ctx, slot, x509.VerifyOptions{Roots: …})` is FIPS 201-3's
PKI-AUTH (9A) or PKI-CAK (9E): the certificate is validated, then the card
signs a random challenge.

### Card management

Writing to the card wants the administrator authenticated with the
administration key, 9B, for the rest of the transaction:

```go
err := card.AuthenticateAdministrator(ctx, piv.AES192, managementKey) // mutual, Appendix A.2

key, err := card.GenerateKey(ctx, piv.SlotSignature, piv.ECCP256) // its public key, from 7F49
err = card.PutCertificate(ctx, piv.SlotSignature, cert)           // or PutCompressedCertificate
err = card.PutObject(ctx, piv.ObjectKeyHistory, value)            // any object, in its wrapper
```

The administrator authenticates the card too: a card that does not know the
key is `piv.ErrAdministratorNotAuthenticated`. `AuthenticateAdministratorOneWay`
is Appendix A.1, for a card that does only that. SP 800-73 has no command
that changes the administration key, and lets a key be generated in 9A, 9C,
9D and 9E only.

### Typed objects

Every object of SP 800-73-5 part 1 is a type, read and written by one generic
method each:

```go
history, err := card.Get[piv.KeyHistory](ctx)            // any of them
printed, err := card.Get[piv.PrintedInformation](ctx)    // after the PIN

err = card.Put(ctx, &piv.PrintedInformation{Name: "A. Person", Expiry: expiry}) // as the administrator
```

They are `CapabilityContainer`, `CHUID`, `Discovery`, `PrintedInformation`,
`KeyHistory`, `SecurityObject`, `BiometricGroup`, `SecureMessagingSigner`,
`PairingCode`, and the biometric records `Fingerprints`, `FacialImage` and
`IrisImages`. Each checks its elements' sizes as the part 1 tables give them,
and writes the empty ones they require. Reading is as strict, but says rather
than refuses: an object a card holds that leaves a mandatory element out is
read as far as it goes, with no error, and `piv.Conformance` names what is
missing:

```go
printed, err := card.Get[piv.PrintedInformation](ctx)
if err := piv.Conformance(printed); err != nil {
	log.Print(err) // piv: object 5FC109 is not as SP 800-73-5 part 1 has it: …
}
```

### The issuer's signatures

The CHUID is signed by its issuer, and the Security Object vouches for the
other objects with their hashes, so that none can be spliced in from another
card. Both are checked with [`cms`](https://github.com/smartcard-go/cms):

```go
chuid, err := card.CHUID(ctx)
signer, chains, err := chuid.VerifySignature(x509.VerifyOptions{Roots: pivRoots})

err = card.VerifyPIN(ctx, piv.ApplicationPIN, pin)               // some hashed objects need it
checked, err := card.VerifySecurityObject(ctx, x509.VerifyOptions{Roots: pivRoots})
```

`VerifySignature` holds the signature to SP 800-73-5 part 1 §3.1.2.1: version
3, `id-PIV-CHUIDSecurityObject`, one signer named by issuer and serial number,
the `pivSigner-DN`, and a certificate asserting `id-PIV-content-signing` that
chains to the roots. Two points the standards leave open are taken both ways,
and say so where they are: whether the CHUID's empty error detection code is
signed, and whether an object's hash is of its value or of it in its 53.

PIV-I cards, issued under the Federal PKI's PIV-I profile, use two
identifiers of their own, which are taken as the PIV ones are: the content
signing usage `id-fpki-pivi-content-signing` (2.16.840.1.101.3.8.7) for
`id-PIV-content-signing`, and the LDS Security Object's content type under the
1.3.27 arc for ICAO's 2.23.136.1.1.1. What this package writes uses the PIV
ones. `piv.ParseFASCN` reads the FASC-N's fields, TIG SCEPACS's.

An issuer signs with the same package: `chuid.Signed(cert, key, crypto.SHA256)`
and `piv.NewSecurityObject(objects, cert, key, crypto.SHA256)`, with the key in
memory or on a card.

### Biometrics

The fingerprints, facial image and iris images are CBEFF records of SP
800-76-2, which package `piv/biometric` decodes down to minutiae and images:

```go
face, err := card.Get[piv.FacialImage](ctx)        // after the PIN
signer, err := face.VerifySignature(*chuid, x509.VerifyOptions{Roots: pivRoots})

record, err := face.CBEFF()                         // header, data block, signature block
facial, err := record.Facial()                      // INCITS 385: the JPEG or JPEG 2000 image
```

`Fingerprints` holds INCITS 378 minutiae (`record.Minutiae()`) and
`IrisImages` ISO/IEC 19794-6 images (`record.Iris()`). The signature is held
to SP 800-76-2 §9.3: the CHUID's FASC-N and card UUID in its signed attributes
and in the header, so a record cannot move to another card, and the CHUID's
key, or a content signing certificate of its own. `biometric.ParseBIT` reads
the on-card comparison templates of the BIT Group Template. `piv.SignBiometric`
signs a record, for an issuer. Comparing biometrics is a matcher's work, and
not here.

### Secure messaging

`SecureMessaging` establishes secure messaging, SP 800-73-5 part 2 §4: key
establishment with the card's secure messaging key, cipher suite 2 or 7, its
CVC checked against the Secure Messaging Certificate Signer, an intermediate
CVC's included, and the certificate's path validated. Every command the
session's `Card` sends then goes encrypted and MACed. It is also FIPS 201-3's
SM-AUTH: the card proved it holds the key its CVC names it by.

```go
s, err := card.SecureMessaging(ctx, &piv.SecureMessagingOptions{
	Verify: x509.VerifyOptions{Roots: pivRoots},
})
id := s.CardUUID()                                            // SM-AUTH: the CVC's subject

err = s.VerifyPIN(ctx, piv.PairingCodeReference, []byte("12345678")) // opens the VCI, contactless
err = s.VerifyPIN(ctx, piv.ApplicationPIN, pin)                     // then the PIN, over it
err = s.VerifyFinger(ctx, piv.PrimaryFingerOCC, minutiae)        // or on-card comparison
```

A key for as long as the program runs, or work in `Do`, takes it as an
option, established afresh in each transaction once PIV is selected:

```go
sm := piv.WithSecureMessaging(&piv.SecureMessagingOptions{Verify: x509.VerifyOptions{Roots: pivRoots}})
s, err := piv.NewSigner(ctx, t, piv.SlotAuthentication, nil, piv.WithPIN(ask), sm) // over the contactless interface too
```

Secure messaging is not a `Transport`, but a layer over one: the Transport is
the way to the card, the layer protects what goes along it. Other secure
channels fit the same place: `piv.WithSecureChannel` takes a function that
sets one up over the selected card, such as GlobalPlatform's SCP03 or SCP11,
which a YubiKey offers in place of PIV's own, from a package that need know
nothing of PIV.

An issuer generates the key with `GenerateSecureMessagingKey` and signs its
CVC with `piv.NewCVC`; how the CVC goes onto the card SP 800-73-5 leaves to
its maker. `VerifyFinger` takes minutiae in the compact on-card comparison
format, 3 bytes each, as SP 800-76-2 §5.5.2 has VERIFY carry them, and checks
their count against the finger's BIT; making them from a fingerprint is a
capture device's work.

### Any data object

`Object` reads any data object with GET DATA, a card maker's included, and
returns its value: the contents of its 53 wrapper, or of the 7E or 7F61 the
Discovery Object and the BIT Group Template come in. `PutObject` writes one.

```go
value, err := card.Object(ctx, piv.ObjectKeyHistory) // C1 01 02 …: Get[piv.KeyHistory] reads it for you
```

### Beyond the standard

The package is SP 800-73 and nothing else, but what a card's maker adds is
built on it from outside, without a change here:

- **Commands of the maker's**, such as a serial number or an attestation:
  `card.Channel()` sends them in the same transaction, the PIN or the
  administrator already verified.
- **Data objects of the maker's**: a type with `Tag`, `MarshalBinary` and
  `UnmarshalBinary` is read and written with `card.Get` and `card.Put`.
- **A secure channel of the maker's**, such as GlobalPlatform's SCP03 or
  SCP11: `piv.WithSecureChannel`.
- **Elements of the maker's in GENERATE ASYMMETRIC KEY PAIR**, such as a
  PIN or touch policy: `card.GenerateKeyWithElements`.
- **A public key a maker's command answers with**, such as a slot's
  metadata, encoded as part 2 table 12 encodes one: `piv.ParsePublicKey`.
- **Key algorithms SP 800-78 does not list**, a maker's: the maker's
  package registers a `piv.KeyAlgorithm` when the program starts, as
  `database/sql` drivers register. For SP 800-78-5's own algorithms the
  package does what the standard says; a key of a registered one is handed
  to the functions it registered, built on `Key.Challenge` and
  `Key.Exponentiate`, GENERAL AUTHENTICATE as SP 800-73-5 part 2 Appendix A
  uses it:

```go
piv.RegisterKeyAlgorithm(piv.KeyAlgorithm{
	ID:   0xF5, // Ed25519, under an identifier of the maker's
	Owns: func(pub crypto.PublicKey) bool { _, ok := pub.(ed25519.PublicKey); return ok },
	ParsePublicKey: func(t piv.PublicKeyTemplate) (crypto.PublicKey, error) {
		return ed25519.PublicKey(t.Point), nil
	},
	Sign: func(ctx context.Context, k *piv.Key, msg []byte, _ crypto.SignerOpts) ([]byte, error) {
		sig, err := k.Challenge(ctx, msg) // the card signs; check it before returning it
		…
	},
})

s, err := piv.NewSigner(ctx, t, piv.SlotSignature, nil)
sig, err := crypto.SignMessage(s, rand.Reader, msg, crypto.Hash(0)) // Ed25519 signs the message itself
```

A `KeyAlgorithm` is a struct of functions: `Sign`, `Decrypt` and `ECDH`,
each nil where the algorithm does not do it. Registering an identifier of
SP 800-78-5's, or one registered already, panics: two makers may give one
identifier different meanings, and a program that uses both must find out
when it starts.

### Test without a card

Package `pivtest` is a PIV card in memory:

```go
card := pivtest.NewCard()
card.SetCertificate(piv.SlotAuthentication, cert)
card.SetCHUID(piv.CHUID{CardUUID: id, Expiry: expiry})
card.SetKey(piv.SlotSignature, priv) // signs, decrypts and agrees for real
card.SetPIN("123456", 3)

c, err := piv.Select(ctx, card) // as a Transmitter

svc := pcsctest.Use(t)          // or behind pcsc's own fake
svc.AddReader("Reader 0", &pcsctest.Card{Respond: card.Respond})
```

It answers in 256-byte pieces with `61XX` and takes chained commands, so code
tested against it meets what a card's long answers look like. With
`SetUpSecureMessaging` it has a secure messaging key, its CVC and a signer
under a root of its own; `SetPairingCode`, `SetFinger` and `SetContactless`
give it a virtual contact interface, on-card comparison, and the contactless
interface's access rules.

## The `piv` command

```
go install github.com/smartcard-go/piv/cmd/piv@latest
```

The commands are `piv GROUP COMMAND`, a group for each thing on the card.
`piv --help` lists the groups, `piv GROUP` the commands in one, and every
command's help has examples.

```
piv readers                    # the readers, numbered, and whether each holds a PIV card
piv info [--roots CA.pem]      # PINs and fingers, each slot's certificate, the CHUID; no PIN needed

# access: PINs, PUK, fingers and the administration key
piv access status              # each PIN's and finger's tries left
piv access verify-pin|change-pin    # --global for the Global PIN
piv access change-puk|unblock-pin
piv access verify-finger FILE  # on-card comparison: a finger's minutiae
piv access check-admin-key [--one-way]

# keys and certificates: SLOT is a key reference: 9a, 9c, 9d, 9e, or 82 to 95
piv keys generate 9a --selfsign --subject "CN=A. Person"   # a key pair, and a certificate for it
piv keys export 9a             # the key's public key, from its certificate
piv keys sign 9c FILE --out SIG                  # SHA-256 by default (--hash, --pss); keys verify checks it
piv keys encrypt|decrypt 9d FILE   # RSA: PKCS #1 v1.5, or --oaep; encrypt needs no card
piv keys ecdh 9d PEER          # the shared secret with PEER's public key, in hex
piv certificates show 9a       # subject, issuer, validity, key, usages, names; --verbose for every detail
piv certificates export|import|delete|selfsign 9a
piv certificates request 9a --subject "CN=A. Person"    # a CSR, signed by the card's key

# objects and biometrics: the card's data
piv objects list
piv objects show|export|import printed-information
piv objects show security-object   # in words: data groups, hashes, signer; --verbose for every element
piv biometrics show|export face    # decoded; export writes the image, --png decoded

# check: is the card genuine?
piv check card --roots CA.pem          # PKI-AUTH; --cak for PKI-CAK, --sm for SM-AUTH
piv check card --sym                   # SYM-CAK, deprecated: the key in hex from PIV_CARD_AUTH_KEY
piv check signatures --roots CA.pem    # the CHUID's, the Security Object's hashes, the biometrics'
```

The groups take their singular names too: `piv cert`, `piv key`, `piv object`,
`piv bio`.

A card's CHUID, biometrics and Security Object are issued from a PKI:
[piv-pki](https://github.com/smartcard-go/piv-pki) enrolls a card, its keys,
certificates and signed objects, from one of its own. The package signs them
for any other.

**The card is reset** when a command is done with it, as `ykman` does: a PIN
verified is not left so for another program to use.

**Secrets.** A PIN, the PUK, or the administration key in hex is asked for without
echo, a new one twice. Scripts set `PIV_PIN`, `PIV_NEW_PIN`, `PIV_PUK`,
`PIV_NEW_PUK` and `PIV_ADMIN_KEY` instead. The administration key's algorithm
is what its length says, AES-192 then 3DES for 24 bytes, unless
`--admin-algorithm` names it. `--global` or `--application` chooses the
PIN where the card has both; otherwise it is the one the Discovery Object puts
first.

**Revocation.** `check card` and `check signatures` check the path they
validate for revoked certificates with `--crl FILE`, a CRL for each CA, or
`--fetch-crls`, from the distribution points the certificates name.

**Secure messaging.** `--secure` sends every command under secure messaging,
the card's CVC checked against the signer it holds; `piv check card
--sm --roots` checks that signer too. `--pair` opens the virtual contact
interface, asking for the pairing code or reading `PIV_PAIRING_CODE`: over a
contactless reader, `piv --pair access verify-pin` then works as it does in contact.
Over NFC without either, `piv` warns before a PIN or the PUK
goes to the card in the clear, where a nearby receiver could capture it.
`--extended` sends long commands as extended APDUs, for a card and reader that
take them.

**Readers.** `--reader` takes a reader's name, the number `piv readers` gives it,
or a part of its name no other reader's has. Without it, `piv` uses the reader whose card has a PIV
application; where several have one, it asks which, rather than guess.

**Scripts.** `--json` writes what a command reports as JSON, whose fields are
added to, not changed. Binary output (a signature, plaintext, an image) is not
written to a terminal: give `--out`, or redirect it. A command that would
replace a key or certificate in use, or an object that holds something, asks
first, or wants `--force`. The exit code says what went wrong:

| Code | Meaning |
|---|---|
| 0 | done |
| 1 | failed |
| 2 | usage |
| 3 | a wrong PIN, PUK or administration key |
| 4 | blocked |
| 5 | no card, or no PIV application |
| 6 | the object or slot is empty |
| 7 | a signature or authentication that does not hold |

**Tracing.** `--trace` writes every command sent to the card and its answer to
standard error, decoded where it can be; PINs, the PUK, the administration key's
exchange, and what a key decrypts are left out.

**Completion.** `piv completion bash|zsh|fish|pwsh` writes the shell's script:
commands, flags, slots, objects and readers complete, each with what it is.

## Layout

```
*.go           package piv: SELECT, data objects, certificates, CHUID, Discovery, PINs, keys
biometric      SP 800-76-2: CBEFF records, minutiae, facial and iris images, BITs
internal/wire  the card command interface: instructions, and each data object as a struct
internal/pkcs1 RSA's padding, RFC 8017, which crypto/rsa does not export
pivtest        a PIV card in memory
cmd/piv        the command
tools          the license and release tools, with a go.mod of their own
```

This repository follows SP 800-73 and nothing else. What a card's maker adds
to the standard belongs in a repository of its own, built on this one.

## Development

```
make vet        # go vet, for each platform
make test       # go test -race
make fuzz       # fuzz each parser of what a card sends back; FUZZTIME=10m for longer
make lint       # golangci-lint
make tidy       # go mod tidy, for the module and for the tools
make release    # tag the next version on main and push it; BUMP=minor to choose
```
