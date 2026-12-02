package api

// CreateFileResponse is the response from
// POST /drive/v2/volumes/{volumeID}/files.
type CreateFileResponse struct {
	// File holds the created draft link and revision identifiers.
	File FileIDInfo `json:"File"`
}
