package api

// VolumeInfo is the detailed volume record returned by GET volume.
type VolumeInfo struct {
	// VolumeID is the Drive volume identifier.
	VolumeID string `json:"VolumeID"`
	// CreateTime is the volume creation timestamp in Unix seconds.
	CreateTime int64 `json:"CreateTime"`
	// ModifyTime is the volume last modification timestamp in Unix seconds.
	ModifyTime int64 `json:"ModifyTime"`
	// UsedSpace is the used storage space in bytes.
	UsedSpace int64 `json:"UsedSpace"`
	// MaxSpace is the maximum volume quota in bytes, or nil if unbounded.
	MaxSpace *int64 `json:"MaxSpace"`
	// State is the numeric volume state.
	State int `json:"State"`
	// Type is the numeric volume type.
	Type int `json:"Type"`
	// Share identifies the volume's main share and root folder link.
	Share ShareReference `json:"Share"`
}
