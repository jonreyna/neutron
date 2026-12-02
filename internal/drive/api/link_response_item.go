package api

// LinkResponseItem pairs a link ID with its per-link operation result in a
// [MultiLinkResponse].
type LinkResponseItem struct {
	// LinkID is the link identifier this status applies to.
	LinkID string `json:"LinkID"`
	// Response holds the per-link code and optional error text.
	Response LinkResponseStatus `json:"Response"`
}
