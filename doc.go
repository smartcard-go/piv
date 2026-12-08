// Package piv reads the PIV card application of NIST SP 800-73 on a smart card
// or security key: the application's properties, its Discovery Object and
// CHUID, and the certificates in its key slots.
//
//	card, err := piv.Select(ctx, tx) // tx is a *pcsc.Tx, or any iso7816.Transmitter
//	cert, err := card.Certificate(ctx, piv.SlotAuthentication)
//
// A [Card] lives as long as the transaction it was selected in: keep every call
// inside one, so that no other application changes the card between them.
//
// Package [github.com/smartcard-go/piv/pivtest] is a PIV card in memory, for
// testing without one.
package piv
