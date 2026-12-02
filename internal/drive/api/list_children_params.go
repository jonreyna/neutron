package api

// ListChildrenParams holds the optional query parameters for
// GET /drive/v2/volumes/{volumeID}/folders/{linkID}/children.
type ListChildrenParams struct {
	// AnchorID continues pagination after the previous page's AnchorID.
	AnchorID string
	// FoldersOnly restricts the listing to subfolders when true.
	FoldersOnly bool
}
