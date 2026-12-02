package api

// FolderIDInfo wraps the link ID returned when creating a folder.
type FolderIDInfo struct {
	// ID is the newly created folder's LinkID.
	ID string `json:"ID"`
}
