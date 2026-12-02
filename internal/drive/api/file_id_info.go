package api

// FileIDInfo holds the link and initial draft revision IDs returned when
// creating a draft file.
type FileIDInfo struct {
	// ID is the new draft file's LinkID.
	ID string `json:"ID"`
	// RevisionID is the initial draft RevisionID.
	RevisionID string `json:"RevisionID"`
	// ClientUID echoes the ClientUID recorded on the draft, if any.
	ClientUID string `json:"ClientUID"`
}
