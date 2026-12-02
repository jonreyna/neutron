package api

import "fmt"

// LinkState represents the lifecycle state of a Proton Drive link.
type LinkState int

const (
	// LinkStateDraft is an uncommitted file draft.
	LinkStateDraft LinkState = 0
	// LinkStateActive is a live, committed link.
	LinkStateActive LinkState = 1
	// LinkStateTrashed is a link in the Drive trash.
	LinkStateTrashed LinkState = 2
	// LinkStateDeleted is a permanently deleted link.
	LinkStateDeleted LinkState = 3

	// stateNameDraft is the label for draft link and revision states.
	stateNameDraft = "draft"
	// stateNameActive is the label for active link and revision states.
	stateNameActive = "active"
)

// String returns the link state name for logs and error messages.
func (s LinkState) String() string {

	switch s {
	case LinkStateDraft:
		return stateNameDraft
	case LinkStateActive:
		return stateNameActive
	case LinkStateTrashed:
		return "trashed"
	case LinkStateDeleted:
		return "deleted"
	default:
		return fmt.Sprintf("link_state(%d)", s)
	}
}
