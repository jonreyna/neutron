package watch

import (
	"context"
	"log/slog"
	"time"

	"github.com/jonreyna/neutron/internal/pipeline"
	"github.com/jonreyna/neutron/internal/store"
)

// Config configures a watch [Daemon]. Source, Store, and Backend are
// required; zero fields elsewhere use the defaults in defaults.go.
type Config struct {
	// Profile names the active profile recorded in status.json.
	Profile string
	// StateDir is the profile state directory where status.json is written.
	StateDir string
	// Source is the absolute local directory root to watch and sync.
	Source string
	// Dest is the remote Proton Drive destination path under /my-files.
	Dest string
	// Excludes holds user exclude patterns; editor temporary excludes are
	// always appended automatically.
	Excludes []string
	// Store is the open manifest store.
	Store *store.Store
	// Backend performs Drive node, upload, move, event, and trash operations.
	Backend BackendInterface
	// Watcher optionally overrides the Linux inotify watcher (for tests).
	Watcher WatcherInterface
	// MaxWatches optionally overrides /proc/sys/fs/inotify/max_user_watches
	// (positive value used directly as the watch budget, for tests).
	MaxWatches int
	// WatchMargin reserves watches below max_user_watches when MaxWatches is
	// zero. Defaults to [DefaultWatchMargin].
	WatchMargin int
	// Delete enables rule-5 trashing of locally deleted items within the
	// sliding MaxDelete window.
	Delete bool
	// MaxDelete pauses deletions when more than MaxDelete items would be
	// trashed within DeleteWindow. Zero defaults to pipeline.DefaultMaxDelete.
	MaxDelete int
	// DeleteWindow sets the sliding window for MaxDelete. Defaults to
	// [DefaultDeleteWindow].
	DeleteWindow time.Duration
	// QuietPeriod is how long a path must stay quiet before upload. Defaults
	// to [DefaultQuietPeriod].
	QuietPeriod time.Duration
	// MaxDelay caps wait time for continuously changing files. Defaults to
	// [DefaultMaxDelay].
	MaxDelay time.Duration
	// RemotePoll sets how often Drive events are polled. Defaults to
	// [DefaultRemotePoll].
	RemotePoll time.Duration
	// ReconcileEvery sets how often a full safety sync pass runs. Defaults
	// to [DefaultReconcileEvery].
	ReconcileEvery time.Duration
	// RenamePairWindow sets how long IN_MOVED_FROM waits for a matching
	// IN_MOVED_TO cookie. Defaults to [DefaultRenamePairWindow].
	RenamePairWindow time.Duration
	// OnChange selects changed-file policy for sync and watch uploads.
	OnChange pipeline.ChangePolicy
	// OnConflict selects conflict policy for sync and watch uploads.
	OnConflict pipeline.ConflictPolicy
	// FolderWorkers caps folder concurrency during reconciles.
	FolderWorkers int
	// FileWorkers caps file upload concurrency during reconciles.
	FileWorkers int
	// MaxBufferBytes caps in-flight byte budget during reconciles.
	MaxBufferBytes int64
	// Logger receives past-tense structured diagnostic logs.
	Logger *slog.Logger
	// OnReady is optionally invoked once the initial sync finishes and
	// inotify watches are armed.
	OnReady func()
	// OnReconcile is optionally invoked after each reconcile pass finishes
	// and the manifest store has been flushed (for example to upload a
	// remote state snapshot).
	OnReconcile func(ctx context.Context) error
}
