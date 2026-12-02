package pgptest

import "github.com/jonreyna/neutron/internal/pgp/packet"

// ComponentInfo describes a primary key or subkey.
type ComponentInfo struct {
	// Fingerprint is the fingerprint.
	Fingerprint []byte
	// Version is the key version.
	Version int
	// Algorithm is the public key algorithm.
	Algorithm packet.PublicKeyAlgorithm
	// Flags are the key flags of the newest valid self-signature.
	Flags uint8
	// Valid is true if a self-signature binding it verified.
	Valid bool
}
