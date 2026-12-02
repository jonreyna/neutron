package api

// CommitRevisionRequest is the request body for
// PUT /drive/v2/volumes/{volumeID}/files/{linkID}/revisions/{revisionID}.
type CommitRevisionRequest struct {
	// ManifestSignature is the armored detached signature over the raw
	// 32-byte SHA-256 digests of every block in ascending index order (or
	// empty data for empty files).
	ManifestSignature string `json:"ManifestSignature"`
	// SignatureAddress is the email address that produced the manifest
	// signature.
	SignatureAddress string `json:"SignatureAddress"`
	// XAttr is the armored compressed PGP message holding file extended
	// attributes, at most 65,535 characters long.
	XAttr string `json:"XAttr"`
	// ChecksumVerified reports whether the uploader verified the content
	// checksum.
	ChecksumVerified bool `json:"ChecksumVerified"`
}
