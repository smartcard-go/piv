# PIV

The PIV Card Application of SP 800-73-5 and the FIPS 201-3 mechanisms built on
it, as a client of the card sees them.

## Cardholder and card

**Card UUID**:
The 16-byte identifier the CHUID carries, and the secure messaging CVC names its card by: what identifies a PIV-I card, whose FASC-N names none.
_Avoid_: GUID (the CHUID element's name, not the identifier's)

**FASC-N Identifier**:
The agency code, system code and credential number of the FASC-N together: what identifies a federal card.
_Avoid_: FASC-N (the whole 25-byte number, of which this is part)

**Administration key**:
The PIV Card Application Administration Key, 9B: the symmetric key that authenticates the card's administrator, who writes objects and generates keys.
_Avoid_: management key, admin key

**Pairing code**:
The eight digits that, verified under secure messaging, open the virtual contact interface.

**On-card comparison (OCC)**:
The card comparing a finger's minutiae with those it holds, verifying the cardholder as a PIN does.
_Avoid_: match-on-card

## Interfaces

**Contact interface**:
The card's chip contacts, over which the card takes every command its access rules allow.

**Contactless interface**:
The card's antenna, over which the card withholds the PIN, the keys the PIN guards, and most objects.
_Avoid_: NFC

**Virtual contact interface (VCI)**:
Secure messaging over the contactless interface, once the pairing code is verified or the Discovery Object waives it: over it, the card acts as over its contact interface.

## Secure messaging

**Secure messaging**:
Commands and answers encrypted and MACed with session keys the card and client establish from the card's secure messaging key.

**Secure messaging key**:
The card's key-agreement key, 04, whose public key its CVC certifies.

**CVC**:
A card verifiable certificate: the card's own, which names it by its Card UUID, or an intermediate one, whose key signs the card's.
_Avoid_: CICC (the spec's symbol for the card's own)

**Content signer**:
The holder of a content signing certificate: the issuer's key that signs the CHUID, the Security Object, the biometrics and the CVCs.

## Authentication mechanisms

**PKI-AUTH**:
The card proving it holds the PIV authentication key, 9A, after the PIN, its certificate validated.

**PKI-CAK**:
The card proving it holds the card authentication key, 9E, with no PIN, its certificate validated.

**SYM-CAK**:
The card proving it holds a symmetric card authentication key, by a challenge the relying party also knows the key for. Deprecated by FIPS 201-3.

**SM-AUTH**:
The card proving it holds its secure messaging key, by establishing secure messaging, its CVC validated.
