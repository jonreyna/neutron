package api

// CreateFolderResponse is the response from
// POST /drive/v2/volumes/{volumeID}/folders.
type CreateFolderResponse struct {
	// Folder contains the new folder's link identifier.
	Folder FolderIDInfo `json:"Folder"`
}
