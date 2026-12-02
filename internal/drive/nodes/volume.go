package nodes

// Volume summarizes the authenticated user's primary Proton Drive volume,
// root share, root folder, and storage quota.
type Volume struct {
	// ID is the primary Drive volume identifier.
	ID string
	// ShareID is the root My Files share identifier.
	ShareID string
	// RootID is the link identifier of the My Files root folder.
	RootID string
	// UsedSpace is the volume's used storage in bytes.
	UsedSpace int64
	// MaxSpace is the volume's storage quota in bytes when HasMaxSpace is
	// true.
	MaxSpace int64
	// HasMaxSpace reports whether the server returned a finite volume quota.
	HasMaxSpace bool
}
