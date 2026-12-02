package api

// EventLinkData identifies the link touched by one Drive volume event.
type EventLinkData struct {
	// LinkID is the changed node's link identifier.
	LinkID string `json:"LinkID"`
	// ParentLinkID is the parent folder's link identifier, if applicable.
	ParentLinkID string `json:"ParentLinkID"`
	// IsShared reports whether the node is currently shared.
	IsShared bool `json:"IsShared"`
	// IsTrashed reports whether the node is currently in trash.
	IsTrashed bool `json:"IsTrashed"`
}
