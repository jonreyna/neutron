package packet

import "fmt"

// Format is a packet header format (RFC 9580 §4.2).
type Format uint8

// The header formats.
const (
	// FormatOpenPGP is the current header format. It encodes every tag
	// and supports Partial Body Lengths.
	FormatOpenPGP Format = iota + 1
	// FormatLegacy is the format that predates RFC 2440. It encodes only
	// tags below 16. Readers must accept it; writers should not use it.
	FormatLegacy
)

// String returns the format's name in RFC 9580.
func (f Format) String() string {

	switch f {
	case FormatOpenPGP:
		return "OpenPGP"
	case FormatLegacy:
		return "Legacy"
	default:
		return fmt.Sprintf("Format(%d)", uint8(f))
	}
}
