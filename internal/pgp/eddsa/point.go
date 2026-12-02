package eddsa

import (
	"crypto/ed25519"
)

// Point returns the public point (0x40 and the 32-octet public key) of
// the secret key seed, its MPI magnitude. It returns
// [packet.ErrMalformed] if the seed is longer than 32 octets.
func Point(seed []byte) ([]byte, error) {

	full, err := pad(seed, "seed")
	if err != nil {
		return nil, err
	}

	defer clear(full)

	// An ed25519.PrivateKey is the seed followed by the public key.
	priv := ed25519.NewKeyFromSeed(full)
	defer clear(priv)

	return append([]byte{pointPrefix}, priv[ed25519.SeedSize:]...), nil
}
