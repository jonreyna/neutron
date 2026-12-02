package main

// captureOptions holds the parsed CLI flags for the hidden
// "neutron debug capture" command.
type captureOptions struct {
	// dest is the remote Proton Drive folder path (for example
	// "/my-files/golden").
	dest string
	// outDir is the destination root for captured text vector folders.
	outDir string
	// clientLabel identifies the uploading client and version (for example
	// "web-2026-12-02" or "cli-0.9.0").
	clientLabel string
	// sessionPath is the path to the throwaway account's session JSON file.
	sessionPath string
	// apiURL optionally overrides the Proton API base URL (used in tests).
	apiURL string
	// throwawayConfirmed requires explicit confirmation that the session
	// belongs to a throwaway account whose keys may be exported as vectors.
	throwawayConfirmed bool
}
