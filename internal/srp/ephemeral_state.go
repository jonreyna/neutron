package srp

import "math/big"

// ephemeralState holds the client secret, its 256-byte little-endian
// public ephemeral A = 2^a mod N, and the scrambling parameter u = H(A || B).
type ephemeralState struct {
	// secret is the random client exponent a in (2*ModulusBits, N-1).
	secret *big.Int
	// public is the 256-byte little-endian client ephemeral A.
	public []byte
	// scrambling is the non-zero SRP scrambling parameter u = H(A || B).
	scrambling *big.Int
}
