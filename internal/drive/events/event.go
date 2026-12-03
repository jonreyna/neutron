package events

import "github.com/jonreyna/neutron/internal/drive/api"

// Event is one change reported by the Proton Drive v2 volume event feed.
type Event struct {
	// ID is the unique event identifier.
	ID string
	// Type classifies the change (delete, create, update, update_metadata).
	Type api.EventType
	// LinkID identifies the changed Drive node.
	LinkID string
	// ParentID identifies the node's parent folder, if applicable.
	ParentID string
	// IsShared reports whether the node is currently shared.
	IsShared bool
	// IsTrashed reports whether the node is currently in trash.
	IsTrashed bool
}
