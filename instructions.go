package piv

import "github.com/smartcard-go/piv/internal/wire"

// The instructions of SP 800-73-5 part 2 §3, as a command's INS byte names
// them: for a program that traces or decodes what is sent to a card, such as
// one that leaves the data of those that carry a PIN out of a log.
const (
	INSSelect              = wire.INSSelect              // §3.1.1 SELECT
	INSGetData             = wire.INSGetData             // §3.1.2 GET DATA
	INSGetResponse         = wire.INSGetResponse         // ISO/IEC 7816-4 GET RESPONSE
	INSVerify              = wire.INSVerify              // §3.2.1 VERIFY: a PIN, the pairing code or a finger
	INSChangeReference     = wire.INSChangeReference     // §3.2.2 CHANGE REFERENCE DATA: a PIN or the PUK, twice
	INSResetRetryCounter   = wire.INSResetRetryCounter   // §3.2.3 RESET RETRY COUNTER: the PUK and a new PIN
	INSGeneralAuthenticate = wire.INSGeneralAuthenticate // §3.2.4 GENERAL AUTHENTICATE
	INSPutData             = wire.INSPutData             // §3.3.1 PUT DATA
	INSGenerateKeyPair     = wire.INSGenerateKeyPair     // §3.3.2 GENERATE ASYMMETRIC KEY PAIR
)
