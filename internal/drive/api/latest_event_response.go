package api

// LatestEventResponse is the response from
// GET /drive/volumes/{volumeID}/events/latest.
type LatestEventResponse struct {
	// EventID is the latest volume event cursor token.
	EventID string `json:"EventID"`
}
