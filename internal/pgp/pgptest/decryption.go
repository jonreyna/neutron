package pgptest

import "github.com/jonreyna/neutron/internal/pgp"

// Decryption is what [Decrypter.Decrypt] reads.
type Decryption struct {
	// Message is the message, armored or binary.
	Message []byte
	// Key is the secret key to decrypt with, or nil when SessionKey is
	// set.
	Key []byte
	// Passphrase unlocks Key, or is nil if it is unprotected.
	Passphrase []byte
	// SessionKey decrypts instead of Key when it is set.
	SessionKey *pgp.SessionKey
	// Verifier is the key to check an inline signature with, or nil.
	Verifier []byte
}
