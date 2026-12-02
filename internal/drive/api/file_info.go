package api

// FileInfo carries the file-specific metadata in a v2 link response.
type FileInfo struct {
	// ActiveRevision is the file's active revision, or nil for an
	// uncommitted draft.
	ActiveRevision *ActiveRevisionInfo `json:"ActiveRevision"`
	// TotalEncryptedSize is the total encrypted size across all revisions.
	TotalEncryptedSize int64 `json:"TotalEncryptedSize"`
	// ContentKeyPacket is the base64-encoded OpenPGP PKESK packet wrapping
	// the file's content session key.
	ContentKeyPacket string `json:"ContentKeyPacket"`
	// MediaType is the file's MIME type.
	MediaType string `json:"MediaType"`
	// ContentKeyPacketSignature is the armored detached signature over the
	// raw content session key, signed by the node key.
	ContentKeyPacketSignature string `json:"ContentKeyPacketSignature"`
}
