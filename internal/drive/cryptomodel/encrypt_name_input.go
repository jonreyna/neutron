package cryptomodel

import "github.com/jonreyna/neutron/internal/pgp"

// EncryptNameInput configures [NameHandler.EncryptName].
type EncryptNameInput struct {
	// Name is the plaintext Drive file or folder name (validated by
	// [ValidateName]).
	Name string
	// ParentKey is the parent folder key to encrypt the name to (non-AEAD).
	ParentKey *pgp.Key
	// SessionKey optionally supplies an existing non-AEAD name session key
	// (used when renaming a node in place without re-encrypting the PKESK).
	SessionKey *pgp.SessionKey
	// SigningKey is the unlocked address key that inline-signs the name.
	SigningKey *pgp.Key
}
