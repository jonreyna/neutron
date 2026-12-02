package api

// ListChildrenResponse is the response from
// GET /drive/v2/volumes/{volumeID}/folders/{linkID}/children.
type ListChildrenResponse struct {
	// LinkIDs lists the child link identifiers on this page.
	LinkIDs []string `json:"LinkIDs"`
	// AnchorID is the cursor for the next page when More is true.
	AnchorID string `json:"AnchorID"`
	// More reports whether additional child pages follow.
	More bool `json:"More"`
}
