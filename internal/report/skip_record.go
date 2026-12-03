package report

// SkipRecord is one JSON line written to the --skip-report file for a
// skipped entry or permanent sync failure.
type SkipRecord struct {
	// Event distinguishes "skip" from "failure".
	Event string `json:"event"`
	// Path is the slash-separated path relative to the sync source root.
	Path string `json:"path"`
	// Reason is the machine-readable skip reason or "failed".
	Reason string `json:"reason"`
	// Detail carries human-readable error or skip context.
	Detail string `json:"detail,omitempty"`
}
