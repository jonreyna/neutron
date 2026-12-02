package api

// FolderInfo carries the folder-specific encrypted fields in a v2 link
// response.
type FolderInfo struct {
	// NodeHashKey is the armored PGP message encrypting the folder's HMAC
	// hash key used to hash child names.
	NodeHashKey string `json:"NodeHashKey"`
	// XAttr is the optional armored PGP message carrying folder extended
	// attributes such as ModificationTime.
	XAttr string `json:"XAttr"`
	// IsImported reports whether the folder was imported by Easy Switch.
	IsImported bool `json:"IsImported"`
}
