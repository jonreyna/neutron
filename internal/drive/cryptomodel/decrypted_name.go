package cryptomodel

import "github.com/jonreyna/neutron/internal/pgp"

// DecryptedName holds a decrypted Drive node name, its recovered session
// key, and best-effort inline signature verification status.
type DecryptedName struct {
	// Name is the decrypted UTF-8 node name.
	Name string
	// SessionKey is the symmetric session key recovered from the message.
	SessionKey *pgp.SessionKey
	// VerifyErr is nil when the inline signature verified against
	// VerifyKeys, or the verification error otherwise.
	VerifyErr error
}
