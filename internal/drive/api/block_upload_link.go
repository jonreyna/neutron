package api

// BlockUploadLink is one storage upload target returned by POST /drive/blocks.
type BlockUploadLink struct {
	// Index is the 1-based block index this upload link belongs to.
	Index int `json:"Index"`
	// BareURL is the storage endpoint URL for POSTing the multipart block.
	BareURL string `json:"BareURL"`
	// Token is the value sent in the pm-storage-token header.
	Token string `json:"Token"`
}
