package keyring

import "math/big"

// dhKeys is one side's Diffie-Hellman key pair in the session group.
type dhKeys struct {
	// priv is the private exponent.
	priv *big.Int
	// pub is the public key, g^priv mod p.
	pub *big.Int
}
