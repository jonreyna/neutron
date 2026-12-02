package api

import "fmt"

// RevisionState represents the lifecycle state of a file revision.
type RevisionState int

const (
	// RevisionStateDraft is an uncommitted upload revision.
	RevisionStateDraft RevisionState = 0
	// RevisionStateActive is the file's current active revision.
	RevisionStateActive RevisionState = 1
	// RevisionStateObsolete is a superseded historical revision.
	RevisionStateObsolete RevisionState = 2
)

// String returns the revision state name for logs and error messages.
func (s RevisionState) String() string {

	switch s {
	case RevisionStateDraft:
		return stateNameDraft
	case RevisionStateActive:
		return stateNameActive
	case RevisionStateObsolete:
		return "obsolete"
	default:
		return fmt.Sprintf("revision_state(%d)", s)
	}
}
