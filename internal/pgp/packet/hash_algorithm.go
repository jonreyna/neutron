package packet

import (
	"crypto/sha1" //nolint:gosec // G505: RFC 9580 keeps SHA-1 for v4 fingerprints, the MDC and old S2K
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"fmt"
	"hash"
)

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

// New returns a new [hash.Hash] computing h. It returns [ErrUnsupported]
// for MD5, RIPEMD-160 and unknown values. SHA-1 is allowed here because
// old S2K specifiers use it; whether a signature may use it is the
// caller's policy.
func (h HashAlgorithm) New() (hash.Hash, error) {

	switch h {
	case HashSHA1:
		return sha1.New(), nil //nolint:gosec // G401: RFC 9580 §3.7.1 allows SHA-1 in S2K, which old keys use
	case HashSHA256:
		return sha256.New(), nil
	case HashSHA384:
		return sha512.New384(), nil
	case HashSHA512:
		return sha512.New(), nil
	case HashSHA224:
		return sha256.New224(), nil
	case HashSHA3256:
		return sha3.New256(), nil
	case HashSHA3512:
		return sha3.New512(), nil
	case HashMD5, HashRIPEMD160:
		return nil, fmt.Errorf("%w: hash %s", ErrUnsupported, h)
	default:
		return nil, fmt.Errorf("%w: hash %s", ErrUnsupported, h)
	}
}
