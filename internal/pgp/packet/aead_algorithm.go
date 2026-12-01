package packet

import "fmt"

// AEADAlgorithm is an AEAD mode ID (RFC 9580 §9.6).
type AEADAlgorithm uint8

// The AEADAlgorithm values this package knows.
const (
	// AEADEAX is EAX mode.
	AEADEAX AEADAlgorithm = 1
	// AEADOCB is OCB mode.
	AEADOCB AEADAlgorithm = 2
	// AEADGCM is GCM mode, the one Proton Drive uses.
	AEADGCM AEADAlgorithm = 3
)

// String returns the name RFC 9580 gives the value, or the type and
// number for a value this package doesn't know.
func (a AEADAlgorithm) String() string {

	switch a {
	case AEADEAX:
		return "EAX"
	case AEADOCB:
		return "OCB"
	case AEADGCM:
		return "GCM"
	default:
		return fmt.Sprintf("AEADAlgorithm(%d)", uint8(a))
	}
}

// NonceSize returns the mode's nonce size in octets (RFC 9580 §9.6), or 0
// for an unknown value.
func (a AEADAlgorithm) NonceSize() int {

	const (
		eaxNonceSize = 16
		ocbNonceSize = 15
		gcmNonceSize = 12
	)

	switch a {
	case AEADEAX:
		return eaxNonceSize
	case AEADOCB:
		return ocbNonceSize
	case AEADGCM:
		return gcmNonceSize
	default:
		return 0
	}
}
