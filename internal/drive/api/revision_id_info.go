package api

// RevisionIDInfo holds the revision ID returned when creating a draft
// revision.
type RevisionIDInfo struct {
	// ID is the new draft revision identifier.
	ID string `json:"ID"`
}
