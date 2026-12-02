package api

// RequestUploadRequest is the request body for POST /drive/blocks.
type RequestUploadRequest struct {
	// AddressID is the Proton address ID signing the upload.
	AddressID string `json:"AddressID"`
	// VolumeID is the Drive volume identifier.
	VolumeID string `json:"VolumeID"`
	// LinkID is the draft file link identifier.
	LinkID string `json:"LinkID"`
	// RevisionID is the draft revision identifier.
	RevisionID string `json:"RevisionID"`
	// BlockList lists the consecutive blocks for which upload URLs are
	// requested.
	BlockList []UploadBlockInput `json:"BlockList"`
}
