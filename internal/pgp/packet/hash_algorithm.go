package packet

import "fmt"

// HashAlgorithm is a hash algorithm ID (RFC 9580 §9.5).
type HashAlgorithm uint8

// The HashAlgorithm values this package knows.
const (
	// HashMD5 is MD5 (deprecated).
	HashMD5 HashAlgorithm = 1
	// HashSHA1 is SHA-1, still required for v4 fingerprints and the MDC.
	HashSHA1 HashAlgorithm = 2
	// HashRIPEMD160 is RIPEMD-160 (deprecated).
	HashRIPEMD160 HashAlgorithm = 3
	// HashSHA256 is SHA2-256.
	HashSHA256 HashAlgorithm = 8
	// HashSHA384 is SHA2-384.
	HashSHA384 HashAlgorithm = 9
	// HashSHA512 is SHA2-512.
	HashSHA512 HashAlgorithm = 10
	// HashSHA224 is SHA2-224.
	HashSHA224 HashAlgorithm = 11
	// HashSHA3256 is SHA3-256.
	HashSHA3256 HashAlgorithm = 12
	// HashSHA3512 is SHA3-512.
	HashSHA3512 HashAlgorithm = 14
)

// String returns the name RFC 9580 gives the value, or the type and
// number for a value this package doesn't know.
func (h HashAlgorithm) String() string {

	switch h {
	case HashMD5:
		return "MD5"
	case HashSHA1:
		return "SHA1"
	case HashRIPEMD160:
		return "RIPEMD160"
	case HashSHA256:
		return "SHA2-256"
	case HashSHA384:
		return "SHA2-384"
	case HashSHA512:
		return "SHA2-512"
	case HashSHA224:
		return "SHA2-224"
	case HashSHA3256:
		return "SHA3-256"
	case HashSHA3512:
		return "SHA3-512"
	default:
		return fmt.Sprintf("HashAlgorithm(%d)", uint8(h))
	}
}
