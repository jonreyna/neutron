package x25519

import (
	"encoding/binary"
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// Ciphertext is an encrypted session key: the algorithm-specific fields
// of an ECDH PKESK (RFC 9580 §5.1.4).
type Ciphertext struct {
	// Ephemeral is the sender's ephemeral public point: 0x40 and the
	// native u-coordinate.
	Ephemeral []byte
	// Wrapped is the AES-wrapped, padded session key.
	Wrapped []byte
}

// PKESK field sizes.
const (
	// mpiLengthSize is the size of an MPI's bit count.
	mpiLengthSize = 2
	// maxWrapped is the largest wrapped key the 1-octet length allows;
	// 255 is reserved.
	maxWrapped = 254
	// bitsPerOctet converts an MPI's bit count to octets.
	bitsPerOctet = 8
)

// ParseCiphertext splits an ECDH PKESK's fields: the ephemeral point as
// an MPI, then the wrapped key with a 1-octet length. It returns
// [packet.ErrMalformed] if the fields don't have that shape.
func ParseCiphertext(fields []byte) (*Ciphertext, error) {

	if len(fields) < mpiLengthSize {
		return nil, fmt.Errorf("%w: ECDH fields of %d octets", packet.ErrMalformed, len(fields))
	}

	n := (int(binary.BigEndian.Uint16(fields)) + bitsPerOctet - 1) / bitsPerOctet
	rest := fields[mpiLengthSize:]

	if n > len(rest) {
		return nil, fmt.Errorf("%w: ephemeral point of %d octets in %d", packet.ErrMalformed, n, len(rest))
	}

	point, rest := rest[:n], rest[n:]
	if len(rest) == 0 || int(rest[0]) != len(rest)-1 || int(rest[0]) > maxWrapped {
		return nil, fmt.Errorf("%w: wrapped key field of %d octets", packet.ErrMalformed, len(rest))
	}

	return &Ciphertext{Ephemeral: point, Wrapped: rest[1:]}, nil
}

// AppendFields appends the ciphertext as ECDH PKESK fields to b.
func (c *Ciphertext) AppendFields(b []byte) ([]byte, error) {

	point, err := packet.NewMPI(c.Ephemeral)
	if err != nil {
		return nil, fmt.Errorf("ephemeral point: %w", err)
	}

	if len(c.Wrapped) > maxWrapped {
		return nil, fmt.Errorf("%w: wrapped key of %d octets", packet.ErrMalformed, len(c.Wrapped))
	}

	b = binary.BigEndian.AppendUint16(b, point.Bits)
	b = append(b, point.Bytes...)
	b = append(b, byte(len(c.Wrapped))) //nolint:gosec // G115: checked against maxWrapped above

	return append(b, c.Wrapped...), nil
}
