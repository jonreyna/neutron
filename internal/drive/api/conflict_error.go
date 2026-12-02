package api

import (
	"encoding/json"
	"fmt"
)

// ConflictError reports a Proton Code 2500 conflict on folder, file,
// revision, or move operations, together with the conflicting link and
// revision IDs decoded from Details.
type ConflictError struct {
	// APIError is the underlying Proton API error returned by the server.
	APIError *Error
	// ExistingID is the LinkID of the conflicting existing node.
	ExistingID string
	// ActiveRevisionID is the conflicting active revision ID, if any.
	ActiveRevisionID string
	// DraftRevisionID is the conflicting draft revision ID, if any.
	DraftRevisionID string
	// DraftClientUID is the ClientUID of the conflicting draft, if any.
	DraftClientUID string
}

// Error returns a concise description of the conflict and its IDs.
func (e *ConflictError) Error() string {

	if e == nil {
		return nilErrorText
	}

	if e.ExistingID != "" {
		return fmt.Sprintf("%s (existing %s)", e.APIError.Error(), e.ExistingID)
	}

	return e.APIError.Error()
}

// Unwrap returns the underlying [*Error] so callers can inspect both
// [*ConflictError] and [*Error] with [errors.As].
func (e *ConflictError) Unwrap() error {

	if e == nil {
		return nil
	}

	return e.APIError
}

// newConflictError builds a [*ConflictError] by decoding conflict details
// from err.Details when present.
func newConflictError(apiErr *Error) *ConflictError {

	ce := &ConflictError{APIError: apiErr}
	if len(apiErr.Details) == 0 {
		return ce
	}

	var details conflictDetails
	if err := json.Unmarshal(apiErr.Details, &details); err != nil {
		return ce
	}

	ce.ExistingID = details.ConflictLinkID
	ce.ActiveRevisionID = details.ConflictRevisionID

	ce.DraftRevisionID = details.ConflictDraftRevisionID
	if ce.DraftRevisionID == "" {
		ce.DraftRevisionID = details.RevisionID
	}

	ce.DraftClientUID = details.ConflictDraftClientUID

	return ce
}
