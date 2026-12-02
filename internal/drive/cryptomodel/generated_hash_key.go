package cryptomodel

// GeneratedHashKey holds a new folder's armored encrypted hash key and its
// raw HMAC-SHA256 key bytes.
type GeneratedHashKey struct {
	// ArmoredHashKey is the armored PGP MESSAGE encrypting and inline-
	// signing HashKey to the folder's node key.
	ArmoredHashKey string
	// HashKey is the plaintext 32-byte base64 HMAC-SHA256 key bytes.
	HashKey []byte
}
