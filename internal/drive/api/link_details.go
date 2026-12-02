package api

// LinkDetails is one entry in a v2 links metadata response. Exactly one of
// Folder or File is populated for folders and files respectively.
type LinkDetails struct {
	// Link holds the common link metadata and key material.
	Link LinkInfo `json:"Link"`
	// Folder holds folder-specific fields when Link.Type is LinkTypeFolder.
	Folder *FolderInfo `json:"Folder"`
	// File holds file-specific fields when Link.Type is LinkTypeFile.
	File *FileInfo `json:"File"`
}
