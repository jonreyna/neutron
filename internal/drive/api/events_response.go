package api

// EventsResponse is the response from
// GET /drive/v2/volumes/{volumeID}/events/{eventID}.
type EventsResponse struct {
	// Events lists the volume change events since the requested cursor.
	Events []EventItem `json:"Events"`
	// EventID is the cursor token for the next events poll.
	EventID string `json:"EventID"`
	// More reports whether additional event pages are immediately ready.
	More bool `json:"More"`
	// Refresh is true when the requested cursor expired and the client must
	// resynchronize state from scratch.
	Refresh bool `json:"Refresh"`
}
