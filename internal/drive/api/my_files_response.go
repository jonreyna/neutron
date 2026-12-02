package api

// MyFilesResponse is the response from GET /drive/v2/shares/my-files.
type MyFilesResponse struct {
	// Volume summarizes the user's primary Drive volume.
	Volume VolumeSummary `json:"Volume"`
	// Share holds the encrypted key material for the root share.
	Share ShareInfo `json:"Share"`
	// Link holds the root folder's metadata and folder key material.
	Link LinkDetails `json:"Link"`
}
