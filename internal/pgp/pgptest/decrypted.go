package pgptest

import "github.com/jonreyna/neutron/internal/pgp"

// Decrypted is what [Decrypter.Decrypt] returns.
type Decrypted struct {
	// Data is the literal data.
	Data []byte
	// SessionKey is the session key, with the SEIPD packet's cipher and
	// mode.
	SessionKey *pgp.SessionKey
	// Verification is nil if an inline signature verified with the
	// verifier, and otherwise says why not, as [pgp.Message] does.
	Verification error
}
