package api

// LoadLinksResponse is the response from the v2 links metadata endpoint.
type LoadLinksResponse struct {
	// Links holds the loaded folder and file details.
	Links []LinkDetails `json:"Links"`
}
