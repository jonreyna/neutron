package main

// repairOptions holds parsed and validated flags for "neutron repair".
type repairOptions struct {
	// profile selects the named profile directory.
	profile string
	// bugID selects affected records by a registered cryptomodel Quirk BugID.
	bugID string
	// writerFilter selects affected records by numeric manifest writer ID.
	writerFilter uint32
	// hasWriterFilter reports whether --writer was provided.
	hasWriterFilter bool
	// dryRun lists affected records without modifying Drive or store.
	dryRun bool
	// source optionally supplies the local sync root for local-first reads.
	source string
	// apiURL overrides Proton's API base URL for offline tests.
	apiURL string
}
