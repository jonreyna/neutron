package packet

import "fmt"

// S2KUsage is the S2K usage octet of a Secret Key packet (RFC 9580
// §3.7.2.1): whether and how the secret key material is protected.
type S2KUsage uint8

// The S2KUsage values this package knows.
const (
	// S2KUsageNone means the secret key material is not encrypted.
	S2KUsageNone S2KUsage = 0
	// S2KUsageAEAD means AEAD encryption with an S2K-derived key.
	S2KUsageAEAD S2KUsage = 253
	// S2KUsageCFB means CFB encryption with a SHA-1 check.
	S2KUsageCFB S2KUsage = 254
	// S2KUsageMalleableCFB means CFB encryption with a 2-octet checksum
	// (read-only).
	S2KUsageMalleableCFB S2KUsage = 255
)

// String returns the name RFC 9580 gives the value, or the type and
// number for a value this package doesn't know.
func (s S2KUsage) String() string {

	switch s {
	case S2KUsageNone:
		return "Unprotected"
	case S2KUsageAEAD:
		return "AEAD"
	case S2KUsageCFB:
		return "CFB"
	case S2KUsageMalleableCFB:
		return "MalleableCFB"
	default:
		return fmt.Sprintf("S2KUsage(%d)", uint8(s))
	}
}
