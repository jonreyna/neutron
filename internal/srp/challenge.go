package srp

// Challenge holds the inputs needed for the client side of Proton's SRP
// login exchange.
type Challenge struct {
	// Version is the SRP auth version returned by /auth/v4/info (3 or 4).
	Version int
	// Password is the user's plaintext login password.
	Password []byte
	// Salt is the decoded 10-byte login salt from /auth/v4/info.
	Salt []byte
	// SignedModulus is the cleartext-signed OpenPGP modulus from
	// /auth/v4/info, verified against [ModulusPublicKey].
	SignedModulus []byte
	// ServerEphemeral is the decoded 256-byte server ephemeral B from
	// /auth/v4/info.
	ServerEphemeral []byte
}
