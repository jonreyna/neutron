package drivetest

// blockRecord stores expected metadata and uploaded ciphertext for one
// block within a revision.
type blockRecord struct {
	// index is the 1-based block index.
	index int
	// token is the pm-storage-token authorizing upload and download.
	token string
	// expectedVerifierToken is the base64 verifier token supplied at
	// POST /drive/blocks.
	expectedVerifierToken string
	// expectedHash is the optional base64 SHA-256 digest supplied at
	// POST /drive/blocks.
	expectedHash string
	// encSignature is the armored encrypted block signature.
	encSignature string
	// ciphertext holds the uploaded encrypted block bytes.
	ciphertext []byte
	// digest is the raw SHA-256 digest of ciphertext.
	digest [32]byte
	// uploaded reports whether the block payload has been POSTed to storage.
	uploaded bool
}
