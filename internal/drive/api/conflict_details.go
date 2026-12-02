package api

// conflictDetails matches Proton's ConflictErrorDetailsDto JSON payload on
// Code 2500 responses.
type conflictDetails struct {
	// ConflictLinkID is the existing link's ID.
	ConflictLinkID string `json:"ConflictLinkID"`
	// ConflictRevisionID is the conflicting active revision ID, if any.
	ConflictRevisionID string `json:"ConflictRevisionID"`
	// ConflictDraftRevisionID is the conflicting draft revision ID, if any.
	ConflictDraftRevisionID string `json:"ConflictDraftRevisionID"`
	// ConflictDraftClientUID is the conflicting draft's ClientUID, if any.
	ConflictDraftClientUID string `json:"ConflictDraftClientUID"`
	// RevisionID is the deprecated alias for ConflictDraftRevisionID.
	RevisionID string `json:"RevisionID"`
}
