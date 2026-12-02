package eddsa

import "github.com/jonreyna/neutron/internal/pgp/packet"

// Signature is an EdDSALegacy signature: the two MPIs of a Signature
// packet's algorithm-specific fields (RFC 9580 §5.2.3.3).
type Signature struct {
	// R is the first half of the Ed25519 signature, without leading zero
	// octets.
	R packet.MPI
	// S is the second half, without leading zero octets.
	S packet.MPI
}
