package armor

import (
	"fmt"
	"strings"
)

// Block is one ASCII-armored block.
type Block struct {
	// Type is the text between "BEGIN " and the closing dashes, such as
	// [TypeMessage].
	Type string
	// Headers are the armor headers, in order. Readers must not trust
	// them; they aren't covered by any signature.
	Headers []Header
	// Data is the binary data the armor encodes.
	Data []byte
	// Checksum is true if the armor carries a CRC24 line: [Decode] sets
	// it when the line was present, and [Encode] writes one when it is
	// set.
	Checksum bool
}

// The armor block types this tool reads and writes (RFC 9580 §6.2).
const (
	// TypeMessage is an encrypted, signed or compressed message.
	TypeMessage = "PGP MESSAGE"
	// TypePublicKey is a transferable public key (a certificate).
	TypePublicKey = "PGP PUBLIC KEY BLOCK"
	// TypePrivateKey is a transferable secret key.
	TypePrivateKey = "PGP PRIVATE KEY BLOCK"
	// TypeSignature is a detached signature.
	TypeSignature = "PGP SIGNATURE"
)

// check returns [ErrMalformed] if the type or a header would break the
// armor: a type with a dash or line break, a header key with a colon, or
// a line break anywhere in a header.
func (b *Block) check() error {

	if b.Type == "" || strings.ContainsAny(b.Type, "-\r\n") {
		return fmt.Errorf("%w: block type %q", ErrMalformed, b.Type)
	}

	for _, h := range b.Headers {
		if h.Key == "" || strings.ContainsAny(h.Key, ":\r\n") || strings.ContainsAny(h.Value, "\r\n") {
			return fmt.Errorf("%w: armor header %q: %q", ErrMalformed, h.Key, h.Value)
		}
	}

	return nil
}
