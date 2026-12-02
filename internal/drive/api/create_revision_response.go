package api

// CreateRevisionResponse is the response from
// POST /drive/v2/volumes/{volumeID}/files/{linkID}/revisions.
type CreateRevisionResponse struct {
	// Revision holds the new draft revision identifier.
	Revision RevisionIDInfo `json:"Revision"`
}
