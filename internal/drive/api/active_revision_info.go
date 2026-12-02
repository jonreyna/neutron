package api

// ActiveRevisionInfo summarizes the active revision embedded in [FileInfo].
type ActiveRevisionInfo struct {
	// RevisionID is the active revision identifier.
	RevisionID string `json:"RevisionID"`
	// CreateTime is the revision creation timestamp in Unix seconds.
	CreateTime int64 `json:"CreateTime"`
	// EncryptedSize is the revision's encrypted byte size on storage.
	EncryptedSize int64 `json:"EncryptedSize"`
	// ChecksumVerified reports whether the uploader verified the content
	// checksum.
	ChecksumVerified bool `json:"ChecksumVerified"`
	// ManifestSignature is the armored detached signature over the ordered
	// raw 32-byte SHA-256 block digests.
	ManifestSignature string `json:"ManifestSignature"`
	// XAttr is the armored compressed PGP message holding file extended
	// attributes.
	XAttr string `json:"XAttr"`
	// SignatureEmail is the email address that signed the revision manifest.
	SignatureEmail string `json:"SignatureEmail"`
}
