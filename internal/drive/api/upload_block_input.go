package api

// UploadBlockInput describes one encrypted block in a POST /drive/blocks
// upload URL request.
type UploadBlockInput struct {
	// Index is the 1-based consecutive block index within the revision.
	Index int `json:"Index"`
	// Size is the encrypted block byte length, when supplied.
	Size int64 `json:"Size,omitempty"`
	// Hash is the base64-encoded SHA-256 digest of the encrypted block,
	// when supplied.
	Hash string `json:"Hash,omitempty"`
	// EncSignature is the armored encrypted detached signature over the
	// plaintext block.
	EncSignature string `json:"EncSignature,omitempty"`
	// Verifier carries the block verifier token derived from the revision's
	// VerificationCode.
	Verifier *VerifierToken `json:"Verifier"`
}
