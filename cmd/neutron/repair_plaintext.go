package main

// repairPlaintext describes a verified local plaintext file obtained for
// repairing one affected record.
type repairPlaintext struct {
	// path is the local file path ready to upload.
	path string
	// source records whether path came from the local tree or a quirk download.
	source repairSource
	// tempPath is non-empty when path is a temporary download to delete after
	// upload.
	tempPath string
}
