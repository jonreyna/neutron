package srp

import "math/big"

// fromLittleEndian interprets b as an unsigned little-endian integer.
func fromLittleEndian(b []byte) *big.Int {

	rev := make([]byte, len(b))
	for i := range b {
		rev[len(b)-1-i] = b[i]
	}

	out := new(big.Int).SetBytes(rev)
	clear(rev)

	return out
}

// toLittleEndian encodes n as a fixed-width 256-byte little-endian slice,
// zero-padded on the most-significant end.
func toLittleEndian(n *big.Int) []byte {

	be := n.Bytes()
	out := make([]byte, ModulusBytes)

	for i := range be {
		out[len(be)-1-i] = be[i]
	}

	clear(be)

	return out
}
