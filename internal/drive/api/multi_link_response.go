package api

// MultiLinkResponse is the response from batch trash and delete endpoints
// (Code 1001).
type MultiLinkResponse struct {
	// Responses lists per-link outcomes for each requested link ID.
	Responses []LinkResponseItem `json:"Responses"`
}
