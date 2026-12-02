package api

// RevisionDetails holds the full revision metadata and block page returned
// by GET /drive/v2/volumes/{volumeID}/files/{linkID}/revisions/{revisionID}.
type RevisionDetails struct {
	// ID is the revision identifier.
	ID string `json:"ID"`
	// State is the lifecycle state (draft, active, or obsolete).
	State RevisionState `json:"State"`
	// Size is the total encrypted size of the revision in bytes.
	Size int64 `json:"Size"`
	// CreateTime is the revision creation timestamp in Unix seconds.
	CreateTime int64 `json:"CreateTime"`
	// ManifestSignature is the armored detached signature over all block
	// digests.
	ManifestSignature string `json:"ManifestSignature"`
	// XAttr is the armored compressed PGP message holding file extended
	// attributes.
	XAttr string `json:"XAttr"`
	// SignatureEmail is the email address that signed the manifest.
	SignatureEmail string `json:"SignatureEmail"`
	// ChecksumVerified reports whether the uploader verified the checksum.
	ChecksumVerified bool `json:"ChecksumVerified"`
	// Blocks holds the requested page of encrypted content blocks.
	Blocks []BlockInfo `json:"Blocks"`
}
