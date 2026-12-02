package api

// BlockInfo describes one encrypted content block returned by
// GET /drive/v2/volumes/{volumeID}/files/{linkID}/revisions/{revisionID}.
type BlockInfo struct {
	// Index is the 1-based block index within the revision.
	Index int `json:"Index"`
	// Hash is the base64-encoded SHA-256 digest of the encrypted block.
	Hash string `json:"Hash"`
	// Token is the storage access token sent in pm-storage-token.
	Token string `json:"Token"`
	// BareURL is the storage endpoint URL for downloading the block.
	BareURL string `json:"BareURL"`
	// EncSignature is the optional armored encrypted block signature.
	EncSignature string `json:"EncSignature"`
	// SignatureEmail is the signing email address for the block, if any.
	SignatureEmail string `json:"SignatureEmail"`
}
