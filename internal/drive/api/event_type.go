package api

import "fmt"

// EventType identifies the kind of change reported by the Drive v2 volume
// events feed.
type EventType int

const (
	// EventTypeDelete reports a permanently deleted node.
	EventTypeDelete EventType = 0
	// EventTypeCreate reports a newly created node.
	EventTypeCreate EventType = 1
	// EventTypeUpdate reports a node content or revision update.
	EventTypeUpdate EventType = 2
	// EventTypeUpdateMetadata reports a node metadata, move, or trash update.
	EventTypeUpdateMetadata EventType = 3
)

// String returns the event type name for logs and error messages.
func (t EventType) String() string {

	switch t {
	case EventTypeDelete:
		return "delete"
	case EventTypeCreate:
		return "create"
	case EventTypeUpdate:
		return "update"
	case EventTypeUpdateMetadata:
		return "update_metadata"
	default:
		return fmt.Sprintf("event_type(%d)", t)
	}
}
