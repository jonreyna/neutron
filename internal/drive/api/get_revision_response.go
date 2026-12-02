package api

// GetRevisionResponse is the response from
// GET /drive/v2/volumes/{volumeID}/files/{linkID}/revisions/{revisionID}.
type GetRevisionResponse struct {
	// Revision holds the requested revision metadata and block page.
	Revision RevisionDetails `json:"Revision"`
}
