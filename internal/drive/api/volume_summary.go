package api

// VolumeSummary is the volume metadata returned by the my-files endpoint.
type VolumeSummary struct {
	// VolumeID is the Drive volume identifier.
	VolumeID string `json:"VolumeID"`
	// UsedSpace is the total bytes currently used on the volume.
	UsedSpace int64 `json:"UsedSpace"`
}
