package packet

import "fmt"

// PublicKeyAlgorithm is a public key algorithm ID (RFC 9580 §9.1).
type PublicKeyAlgorithm uint8

// The PublicKeyAlgorithm values this package knows.
const (
	// PublicKeyRSA is RSA, for encryption and signing.
	PublicKeyRSA PublicKeyAlgorithm = 1
	// PublicKeyRSAEncryptOnly is RSA for encryption only (deprecated).
	PublicKeyRSAEncryptOnly PublicKeyAlgorithm = 2
	// PublicKeyRSASignOnly is RSA for signing only (deprecated).
	PublicKeyRSASignOnly PublicKeyAlgorithm = 3
	// PublicKeyElgamal is Elgamal, for encryption only.
	PublicKeyElgamal PublicKeyAlgorithm = 16
	// PublicKeyDSA is DSA.
	PublicKeyDSA PublicKeyAlgorithm = 17
	// PublicKeyECDH is ECDH, the key exchange used with Curve25519Legacy.
	PublicKeyECDH PublicKeyAlgorithm = 18
	// PublicKeyECDSA is ECDSA.
	PublicKeyECDSA PublicKeyAlgorithm = 19
	// PublicKeyEdDSALegacy is EdDSALegacy, the Ed25519 encoding v4 keys use.
	PublicKeyEdDSALegacy PublicKeyAlgorithm = 22
	// PublicKeyX25519 is X25519 with the native RFC 9580 encoding.
	PublicKeyX25519 PublicKeyAlgorithm = 25
	// PublicKeyX448 is X448.
	PublicKeyX448 PublicKeyAlgorithm = 26
	// PublicKeyEd25519 is Ed25519 with the native RFC 9580 encoding.
	PublicKeyEd25519 PublicKeyAlgorithm = 27
	// PublicKeyEd448 is Ed448.
	PublicKeyEd448 PublicKeyAlgorithm = 28
)

// String returns the name RFC 9580 gives the value, or the type and
// number for a value this package doesn't know.
func (p PublicKeyAlgorithm) String() string {

	switch p {
	case PublicKeyRSA:
		return "RSA"
	case PublicKeyRSAEncryptOnly:
		return "RSA (Encrypt-Only)"
	case PublicKeyRSASignOnly:
		return "RSA (Sign-Only)"
	case PublicKeyElgamal:
		return "Elgamal"
	case PublicKeyDSA:
		return "DSA"
	case PublicKeyECDH:
		return "ECDH"
	case PublicKeyECDSA:
		return "ECDSA"
	case PublicKeyEdDSALegacy:
		return "EdDSALegacy"
	case PublicKeyX25519:
		return "X25519"
	case PublicKeyX448:
		return "X448"
	case PublicKeyEd25519:
		return "Ed25519"
	case PublicKeyEd448:
		return "Ed448"
	default:
		return fmt.Sprintf("PublicKeyAlgorithm(%d)", uint8(p))
	}
}
