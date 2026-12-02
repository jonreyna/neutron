package api

// LinkIDsRequest is the request body for batch link metadata, trash, and
// delete endpoints.
type LinkIDsRequest struct {
	// LinkIDs lists the volume link identifiers to operate on.
	LinkIDs []string `json:"LinkIDs"`
}
