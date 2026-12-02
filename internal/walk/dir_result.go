package walk

// DirResult holds the partitioned, name-sorted contents of one scanned
// directory.
type DirResult struct {
	// RelDir is the normalized slash-separated relative path of the scanned
	// directory (empty string for the root).
	RelDir string
	// Dirs lists accepted subdirectories on the same filesystem.
	Dirs []Entry
	// Files lists accepted regular files on the same filesystem.
	Files []Entry
	// Excluded lists entries matched by exclude rules.
	Excluded []ExcludedEntry
	// Skipped lists entries skipped for typed reasons.
	Skipped []SkippedEntry
}
