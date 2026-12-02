package api

// PendingHash describes an uncommitted draft occupying a name hash under a
// parent folder.
type PendingHash struct {
	// Hash is the conflicting hex name hash.
	Hash string `json:"Hash"`
	// LinkID is the draft file's link identifier.
	LinkID string `json:"LinkID"`
	// RevisionID is the draft revision identifier.
	RevisionID string `json:"RevisionID"`
	// ClientUID is the client UID that created the draft, if set.
	ClientUID string `json:"ClientUID"`
}
