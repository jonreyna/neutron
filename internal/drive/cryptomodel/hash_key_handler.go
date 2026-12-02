package cryptomodel

import "github.com/jonreyna/neutron/internal/pgp"

// HashKeyHandler generates and decrypts folder HMAC-SHA256 hash keys.
type HashKeyHandler interface {
	// GenerateHashKey creates a random 32-byte base64 hash key encrypted
	// and inline-signed to folderKey.
	GenerateHashKey(folderKey *pgp.Key) (*GeneratedHashKey, error)
	// DecryptHashKey decrypts an armored folder hash key with folderKey and
	// checks its inline signature against folderKey and extraVerifyKeys.
	DecryptHashKey(armoredHashKey string, folderKey *pgp.Key, extraVerifyKeys *pgp.Keyring) (DecryptedHashKey, error)
}
