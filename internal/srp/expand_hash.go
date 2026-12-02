package srp

import (
	"crypto/sha512"
)

// expandedParts is the number of SHA-512 digests concatenated by expandHash
// (4 * 64 = 256 bytes, matching the 2048-bit SRP modulus).
const expandedParts = 4

// expandHash computes Proton's 256-byte expanded SHA-512 hash:
// SHA-512(data || 0) || SHA-512(data || 1) || SHA-512(data || 2) ||
// SHA-512(data || 3). It never mutates data.
func expandHash(data []byte) []byte {

	out := make([]byte, 0, expandedParts*sha512.Size)
	h := sha512.New()

	var suffix [1]byte

	for i := range byte(expandedParts) {
		suffix[0] = i
		h.Reset()
		h.Write(data)
		h.Write(suffix[:])
		out = h.Sum(out)
	}

	return out
}
