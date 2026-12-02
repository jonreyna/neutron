package api

// CreateRevisionRequest is the request body for
// POST /drive/v2/volumes/{volumeID}/files/{linkID}/revisions.
type CreateRevisionRequest struct {
	// CurrentRevisionID is the file's current active revision identifier.
	CurrentRevisionID string `json:"CurrentRevisionID"`
	// ClientUID optionally identifies the uploader owning the draft.
	ClientUID string `json:"ClientUID,omitempty"`
	// IntendedUploadSize is the coarsened upload size for quota checking.
	IntendedUploadSize *int64 `json:"IntendedUploadSize"`
}
