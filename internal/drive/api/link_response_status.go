package api

// LinkResponseStatus holds the per-link result code and optional error
// message inside a [MultiLinkResponse].
type LinkResponseStatus struct {
	// Code is the Proton response code for this individual link.
	Code Code `json:"Code"`
	// Error is the error message when Code is not OK.
	Error string `json:"Error"`
}
