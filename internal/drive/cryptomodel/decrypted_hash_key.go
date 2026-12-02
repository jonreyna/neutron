package cryptomodel

// DecryptedHashKey holds a folder's decrypted HMAC-SHA256 key bytes and
// best-effort inline signature verification status.
type DecryptedHashKey struct {
	// HashKey is the decrypted HMAC-SHA256 key bytes.
	HashKey []byte
	// VerifyErr is nil when the inline signature verified against the
	// folder key or extra verification keys, or the verification error
	// otherwise.
	VerifyErr error
}
