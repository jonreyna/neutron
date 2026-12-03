package main

// restoreOptions holds the parsed and validated flags for "neutron restore".
type restoreOptions struct {
	// profile selects the named profile directory holding session.json.
	profile string
	// from is the cleaned remote Proton Drive path under /my-files.
	from string
	// to is the cleaned absolute local destination directory path.
	to string
	// overwrite allows replacing existing local files whose content differs.
	overwrite bool
	// state downloads the remote manifest state snapshot into the profile's
	// state directory instead of restoring user files.
	state bool
	// concurrencyFolders caps how many remote folders are listed at once.
	concurrencyFolders int
	// concurrencyFiles caps how many files are downloaded at once.
	concurrencyFiles int
	// apiURL overrides Proton's API base URL for offline tests.
	apiURL string
}
