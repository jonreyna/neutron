package api

// ShareReference identifies a volume's primary share and root link.
type ShareReference struct {
	// ShareID is the volume's main share identifier.
	ShareID string `json:"ShareID"`
	// LinkID is the root folder link identifier.
	LinkID string `json:"LinkID"`
}
