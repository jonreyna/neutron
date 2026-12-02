package api

// VolumeResponse is the response from GET /drive/volumes/{volumeID}.
type VolumeResponse struct {
	// Volume holds the requested Drive volume's attributes and quota.
	Volume VolumeInfo `json:"Volume"`
}
