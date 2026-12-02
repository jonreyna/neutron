package api

// EventItem is one change record returned by
// GET /drive/v2/volumes/{volumeID}/events/{eventID}.
type EventItem struct {
	// EventID is the unique identifier for this event entry.
	EventID string `json:"EventID"`
	// EventType classifies the change (delete, create, update, metadata).
	EventType EventType `json:"EventType"`
	// Link identifies the affected Drive node.
	Link EventLinkData `json:"Link"`
}
