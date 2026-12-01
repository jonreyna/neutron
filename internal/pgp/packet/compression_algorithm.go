package packet

import "fmt"

// CompressionAlgorithm is a compression algorithm ID (RFC 9580 §9.4).
type CompressionAlgorithm uint8

// The CompressionAlgorithm values this package knows.
const (
	// CompressionUncompressed means no compression.
	CompressionUncompressed CompressionAlgorithm = 0
	// CompressionZIP is raw DEFLATE (RFC 1951).
	CompressionZIP CompressionAlgorithm = 1
	// CompressionZLIB is ZLIB (RFC 1950).
	CompressionZLIB CompressionAlgorithm = 2
	// CompressionBZip2 is BZip2.
	CompressionBZip2 CompressionAlgorithm = 3
)

// String returns the name RFC 9580 gives the value, or the type and
// number for a value this package doesn't know.
func (c CompressionAlgorithm) String() string {

	switch c {
	case CompressionUncompressed:
		return "Uncompressed"
	case CompressionZIP:
		return "ZIP"
	case CompressionZLIB:
		return "ZLIB"
	case CompressionBZip2:
		return "BZip2"
	default:
		return fmt.Sprintf("CompressionAlgorithm(%d)", uint8(c))
	}
}
