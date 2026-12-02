package api

// GetRevisionParams holds query parameters for
// GET /drive/v2/volumes/{volumeID}/files/{linkID}/revisions/{revisionID}.
type GetRevisionParams struct {
	// FromBlockIndex is the 1-based starting block index to fetch.
	FromBlockIndex int
	// PageSize limits how many blocks are returned per page.
	PageSize int
	// NoBlockURLs omits block download URLs when true (metadata only).
	NoBlockURLs bool
}
