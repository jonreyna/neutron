package packet

import (
	"encoding/binary"
	"math/bits"
)

// MPI is a multiprecision integer as OpenPGP encodes it (RFC 9580 §3.2):
// a 2-octet bit count followed by the big-endian magnitude.
type MPI struct {
	// Bits is the bit count from the wire. [NewMPI] sets it to the exact
	// bit length of the value. A parsed MPI keeps what its encoder wrote,
	// so serializing it again gives back the same octets.
	Bits uint16
	// Bytes is the big-endian magnitude, (Bits+7)/8 octets long.
	Bytes []byte
}

// NewMPI returns the MPI for the big-endian magnitude b, without leading
// zero octets and with its exact bit length. It returns [ErrMalformed] if
// the value needs more than 65,535 bits.
func NewMPI(b []byte) (MPI, error) {

	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}

	if len(b) == 0 {
		return MPI{}, nil
	}

	n, err := narrow[uint16](len(b)*bitsPerOctet-bits.LeadingZeros8(b[0]), "MPI bit count")
	if err != nil {
		return MPI{}, err
	}

	return MPI{Bits: n, Bytes: b}, nil
}

// Append appends the MPI's wire form, its bit count and magnitude, to b.
func (m *MPI) Append(b []byte) []byte {
	return append(binary.BigEndian.AppendUint16(b, m.Bits), m.Bytes...)
}

// ParseMPIs reads one MPI per name from data, which must hold exactly
// those MPIs, as RSA secret key fields and RSA PKESK fields do. It returns
// [ErrMalformed] if data is short, or has octets left over.
func ParseMPIs(data []byte, names ...string) ([]MPI, error) {

	c := newCursor(data)
	mpis := readMPIs(c, names...)

	if err := c.done("MPIs"); err != nil {
		return nil, err
	}

	return mpis, nil
}
