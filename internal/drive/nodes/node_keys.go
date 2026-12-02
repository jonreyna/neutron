package nodes

import "github.com/jonreyna/neutron/internal/pgp"

// NodeKeys holds the unlocked OpenPGP keys and session material for a
// decrypted Drive node.
type NodeKeys struct {
	// Key is the unlocked OpenPGP private key belonging to the node.
	Key *pgp.Key
	// Passphrase is the decrypted node key passphrase.
	Passphrase string
	// PassphraseSessionKey is the session key recovered from NodePassphrase.
	PassphraseSessionKey *pgp.SessionKey
	// HashKey is the decrypted 32-byte HMAC-SHA256 folder lookup key, or nil
	// for non-folder nodes.
	HashKey []byte
	// NameSessionKey is the optional session key recovered from Name.
	NameSessionKey *pgp.SessionKey
}
