package armor

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
)

// lineLength is how many base64 characters Encode puts on a line, as
// OpenPGP.js and GnuPG do. RFC 9580 allows up to 76.
const lineLength = 64

// Encode returns the armored form of b. It fails if the type or a header
// would break the armor: a type with a dash or line break, a header key
// with a colon, or a line break anywhere in a header.
func Encode(b *Block) ([]byte, error) {

	if err := b.check(); err != nil {
		return nil, err
	}

	var out bytes.Buffer

	out.WriteString(beginPrefix + b.Type + dashes + "\n")

	for _, h := range b.Headers {
		out.WriteString(h.Key + ": " + h.Value + "\n")
	}

	out.WriteString("\n")

	encoded := base64.StdEncoding.EncodeToString(b.Data)
	for len(encoded) > lineLength {
		out.WriteString(encoded[:lineLength] + "\n")
		encoded = encoded[lineLength:]
	}

	if encoded != "" {
		out.WriteString(encoded + "\n")
	}

	if b.Checksum {
		// The CRC24 is the low three octets of the 4-octet big-endian form.
		crc := binary.BigEndian.AppendUint32(nil, crc24(b.Data))
		out.WriteString("=" + base64.StdEncoding.EncodeToString(crc[1:]) + "\n")
	}

	out.WriteString(endPrefix + b.Type + dashes + "\n")

	return out.Bytes(), nil
}
