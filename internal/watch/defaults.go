package watch

import "time"

const (
	// DefaultQuietPeriod is the quiet delay before uploading a coalesced path.
	DefaultQuietPeriod = 2 * time.Second
	// DefaultMaxDelay is the maximum wait for a continuously modified file.
	DefaultMaxDelay = 30 * time.Second
	// DefaultRemotePoll is the default interval for polling Drive events.
	DefaultRemotePoll = 60 * time.Second
	// MinRemotePoll is the minimum allowed --remote-poll interval.
	MinRemotePoll = 30 * time.Second
	// DefaultReconcileEvery is the default interval between safety reconciles.
	DefaultReconcileEvery = 6 * time.Hour
	// DefaultRenamePairWindow is the maximum wait to pair IN_MOVED_FROM and
	// IN_MOVED_TO events sharing a cookie.
	DefaultRenamePairWindow = 500 * time.Millisecond
	// DefaultDeleteWindow is the sliding window over which --max-delete is
	// enforced in watch mode.
	DefaultDeleteWindow = 10 * time.Minute
	// DefaultWatchMargin reserves watches below max_user_watches for other
	// processes on the machine.
	DefaultWatchMargin = 4096
)

// DefaultEditorExcludes returns the editor temporary filename patterns
// always excluded in watch mode so atomic saves upload once under the real
// filename.
func DefaultEditorExcludes() []string {
	return []string{"*.swp", "*~", ".#*", "4913", "*.tmp", ".neutron-state/"}
}
