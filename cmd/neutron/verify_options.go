package main

// verifyOptions holds parsed flags for "neutron verify".
type verifyOptions struct {
	// profile selects the named profile directory holding session and store.
	profile string
	// sample caps the number of synced files re-downloaded when all is false.
	sample int
	// all verifies every matching synced file record.
	all bool
	// writerFilter restricts verification to one numeric writer ID when set.
	writerFilter uint32
	// hasWriterFilter reports whether --writer was supplied.
	hasWriterFilter bool
	// apiURL overrides Proton's API base URL for offline tests.
	apiURL string
}
