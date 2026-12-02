package walk

// ExcludedEntry describes a local directory or file omitted because it
// matched an exclude rule.
type ExcludedEntry struct {
	// Name is the single-segment filename.
	Name string
	// RelPath is the slash-separated path relative to the scan root.
	RelPath string
	// IsDir reports whether the excluded entry is a directory.
	IsDir bool
	// Pattern is the first exclude pattern that matched RelPath.
	Pattern string
}
