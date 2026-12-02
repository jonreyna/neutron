package store

import "fmt"

// Status describes the sync state of a manifest record.
type Status uint8

// Record statuses stored on disk.
const (
	// StatusSynced means the local item matches the remote Drive node.
	StatusSynced Status = 1
	// StatusSkippedConflict means an untracked name collision was skipped.
	StatusSkippedConflict Status = 2
	// StatusTrashed means the remote Drive node was moved to trash.
	StatusTrashed Status = 3
	// StatusDryRun records an entry seen during a dry run.
	StatusDryRun Status = 4
)

// String returns the canonical name of s.
func (s Status) String() string {

	switch s {
	case StatusSynced:
		return "synced"
	case StatusSkippedConflict:
		return "skipped_conflict"
	case StatusTrashed:
		return "trashed"
	case StatusDryRun:
		return "dry_run"
	default:
		return fmt.Sprintf("status(%d)", s)
	}
}

// valid reports whether s is a known record status.
func (s Status) valid() bool {

	switch s {
	case StatusSynced, StatusSkippedConflict, StatusTrashed, StatusDryRun:
		return true
	default:
		return false
	}
}
