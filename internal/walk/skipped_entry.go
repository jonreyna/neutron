package walk

import "github.com/jonreyna/neutron/internal/filter"

// SkippedEntry describes a non-excluded entry omitted for a typed reason
// (special file, invalid name, mount crossing, or stat error).
type SkippedEntry struct {
	// Name is the single-segment filename.
	Name string
	// RelPath is the slash-separated path relative to the scan root.
	RelPath string
	// Reason is the typed skip classification.
	Reason filter.SkipReason
	// Detail provides human-readable context for skip reports.
	Detail string
}
