// Package piv is the PIV card application of NIST SP 800-73-5 on a smart card
// or security key, as the standard defines it, on any PIV card:
//
//   - reading: the application's properties, every data object of part 1 as
//     a type ([Card.Get]), and the certificates in the key slots;
//   - the PINs, the PUK, the pairing code and on-card comparison
//     ([Card.VerifyPIN], [Card.VerifyFinger]);
//   - the keys, used through the card ([Key]): signing, as a
//     [crypto.MessageSigner] too, RSA decryption and ECDH;
//   - card management: the administrator ([Card.AuthenticateAdministrator]),
//     generating keys, and writing objects and certificates;
//   - authenticating the card: PKI-AUTH and PKI-CAK ([Card.Authenticate]),
//     and the deprecated SYM-CAK ([Card.AuthenticateSymmetric]);
//   - the issuer's signatures on the CHUID, the Security Object and the
//     biometrics, checked and made;
//   - secure messaging and the virtual contact interface
//     ([Card.SecureMessaging]).
//
// Every way to a card is a [Transport]: a PC/SC reader, a card in memory, or
// any other that holds a card for one transaction. [Do] runs work in one
// transaction; [NewSigner] and [NewDecrypter] are keys for as long as a
// program likes, a transaction for each operation:
//
//	cert, err := piv.Do(ctx, t, func(card *piv.Card) (*x509.Certificate, error) {
//		return card.Certificate(ctx, piv.SlotAuthentication)
//	})
//	s, err := piv.NewSigner(ctx, t, piv.SlotAuthentication, nil, piv.WithPIN(ask))
//
// A Card lives as long as the transaction it was selected in: keep every call
// inside one, so that no other application changes the card between them.
//
// # Errors
//
// Every error says "piv:" once, before what went wrong. A refusal of the card's
// is a [Status], which [errors.Is] matches with [ErrNotFound],
// [ErrSecurityNotSatisfied], [ErrVerificationFailed], [ErrBlocked] and the
// rest, and whose RetriesLeft [VerificationStatusOf] reads after a wrong PIN.
// What the package refuses before sending anything is one of its own
// sentinels, such as [ErrReferenceData] or [ErrNotForSlot].
//
// # Reading the code against the standard
//
// Each section of the standard is a file of its own, and its comments cite
// the section, table or appendix they follow:
//
//   - SP 800-73-5 part 1, the data model: the data objects of table 3 and
//     GET DATA, card.go; reading and writing each as a type, object.go;
//     each object of part 1's tables, objects.go, chuid.go (table 10),
//     discovery.go (table 19), securityobject.go (table 13) and
//     certificate.go (tables 11, 16 to 18, and 21 to 40); the key
//     references (table 5), slot.go; the issuer's
//     signatures of §3.1.2.1, signature.go and biometrics.go; the FASC-N,
//     fascn.go.
//   - SP 800-73-5 part 2, the commands: SELECT (§3.1.1), card.go and
//     application.go; reference data (§2.4.3), reference.go; VERIFY, CHANGE
//     REFERENCE DATA and RESET RETRY COUNTER (§3.2.1 to §3.2.3), verify.go;
//     GENERAL AUTHENTICATE (§3.2.4), generalauthenticate.go and key.go;
//     PUT DATA (§3.3.1), put.go; GENERATE ASYMMETRIC KEY PAIR (§3.3.2),
//     generate.go;
//     secure messaging (§4), securemessaging.go and cvc.go, with the
//     session keys' derivation (§4.1.6), the key confirmation cryptogram
//     (§4.1.7) and the channel itself (§4.2) in internal/sm, and its MAC in
//     internal/cmac; the instructions, instructions.go; each command's data
//     as a struct, its tags as the standard prints them, internal/wire.
//   - RFC 8017, RSA's padding, which the card does not apply: internal/pkcs1.
//   - SP 800-73-5 part 2 Appendix A, the keys used: the administrator (A.1
//     and A.2), admin.go; authentication (A.3, and part 1 Appendix B.1.3's
//     symmetric card authentication key), authenticate.go; signing
//     (A.4), sign.go; key establishment (A.5), keyestablishment.go.
//   - SP 800-78-5, the algorithms: algorithm.go, and its keys, key.go.
//
// What is not of the standard says so where it begins: how the package
// reaches a card, transport.go; keys beyond a transaction, signer.go; the
// options, options.go; the names it takes from ISO/IEC 7816-4, iso7816.go;
// its errors, errors.go; and what a card maker adds, extension.go.
//
// Package [github.com/smartcard-go/piv/pivtest] is a PIV card in memory, for
// testing without one.
package piv
