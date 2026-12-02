package cryptomodel

import "github.com/jonreyna/neutron/internal/pgp"

// ContentKeyHandler generates and decrypts file content session keys.
type ContentKeyHandler interface {
	// GenerateContentKey generates a fresh file content session key
	// matching fileKey's AEAD preference, wraps it in a PKESK packet, and
	// signs the raw session key bytes with fileKey.
	GenerateContentKey(fileKey *pgp.Key) (*GeneratedContentKey, error)
	// DecryptContentKey unwraps a base64 ContentKeyPacket with fileKey and
	// optionally verifies its detached signature.
	DecryptContentKey(in *DecryptContentKeyInput) (*DecryptedContentKey, error)
}
