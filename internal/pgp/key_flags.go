package pgp

import "github.com/jonreyna/neutron/internal/pgp/packet"

// KeyFlags is the first octet of a Key Flags subpacket (RFC 9580
// §5.2.3.29): what a key component may be used for.
type KeyFlags uint8

// The KeyFlags bits this package reads and writes.
const (
	// KeyFlagsCertify means the key may certify other keys and User IDs.
	KeyFlagsCertify KeyFlags = 0x01
	// KeyFlagsSign means the key may sign data.
	KeyFlagsSign KeyFlags = 0x02
	// KeyFlagsEncryptCommunications means the key may encrypt messages.
	KeyFlagsEncryptCommunications KeyFlags = 0x04
	// KeyFlagsEncryptStorage means the key may encrypt stored data.
	KeyFlagsEncryptStorage KeyFlags = 0x08
	// KeyFlagsEncrypt is either encryption flag.
	KeyFlagsEncrypt = KeyFlagsEncryptCommunications | KeyFlagsEncryptStorage
)

// defaultKeyFlags returns the flags a component gets when its
// self-signature has no Key Flags subpacket: whatever its algorithm can
// do.
func defaultKeyFlags(alg packet.PublicKeyAlgorithm) KeyFlags {

	switch alg {
	case packet.PublicKeyEdDSALegacy, packet.PublicKeyEd25519, packet.PublicKeyEd448, packet.PublicKeyECDSA,
		packet.PublicKeyDSA, packet.PublicKeyRSASignOnly:
		return KeyFlagsCertify | KeyFlagsSign
	case packet.PublicKeyECDH, packet.PublicKeyX25519, packet.PublicKeyX448, packet.PublicKeyElgamal,
		packet.PublicKeyRSAEncryptOnly:
		return KeyFlagsEncrypt
	case packet.PublicKeyRSA:
		return KeyFlagsCertify | KeyFlagsSign | KeyFlagsEncrypt
	default:
		return 0
	}
}
