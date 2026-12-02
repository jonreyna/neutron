package api

// KeySaltsResponse is the response body for GET /core/v4/keys/salts.
type KeySaltsResponse struct {
	// KeySalts lists the user's key salts.
	KeySalts []KeySaltInfo `json:"KeySalts"`
}
