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
//	s, err := piv.NewSigner(ctx, t, piv.SlotAuthentication, piv.WithPIN(ask))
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
// Package [github.com/smartcard-go/piv/pivtest] is a PIV card in memory, for
// testing without one.
package piv
