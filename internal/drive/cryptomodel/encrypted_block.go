package cryptomodel

// EncryptedBlock holds the ciphertext, encrypted signature, SHA-256 digest,
// and verifier token produced by [BlockHandler.EncryptBlock].
type EncryptedBlock struct {
	// Ciphertext is the binary SEIPD packet (v2 for AEAD, v1 for legacy).
	Ciphertext []byte
	// EncSignature is the armored non-AEAD PGP MESSAGE wrapping the
	// detached binary signature over the plaintext block.
	EncSignature string
	// Digest is the raw 32-byte SHA-256 digest of Ciphertext, appended to
	// the manifest input in block index order.
	Digest []byte
	// Hash is the standard base64 encoding of Digest sent to /drive/blocks.
	Hash string
	// VerifierToken is the base64 XOR verifier token when a verification
	// code was supplied, or empty otherwise.
	VerifierToken string
}
