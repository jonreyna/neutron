package pipeline

import (
	"log/slog"
	"time"

	"github.com/jonreyna/neutron/internal/store"
)

// Config configures a [Runner]. Scanner, Store, and Backend are required;
// zero values for concurrency, budget, retry, and policy fields use the
// defaults defined by the sync pipeline design.
type Config struct {
	// Source is the absolute local root directory corresponding to Scanner.
	Source string
	// Dest is the remote Proton Drive destination path (for example
	// "/my-files/backup").
	Dest string
	// Scanner reads one local directory on demand.
	Scanner ScannerInterface
	// Store is the profile's manifest store.
	Store *store.Store
	// Backend executes Proton Drive node and file operations.
	Backend BackendInterface
	// FolderWorkers caps concurrent folder creation and scan workers.
	// Defaults to DefaultFolderWorkers (8).
	FolderWorkers int
	// FileWorkers caps concurrent file send/upload workers.
	// Defaults to DefaultFileWorkers (12).
	FileWorkers int
	// PrepareWorkers caps concurrent small-file prepare workers.
	// Defaults to FileWorkers.
	PrepareWorkers int
	// MaxBufferBytes caps total prepared and streaming bytes held in flight
	// via [syncx.Weighted]. Defaults to DefaultMaxBufferBytes (256 MiB).
	MaxBufferBytes int64
	// MaxRetries caps transient retries per folder or file.
	// Defaults to DefaultMaxRetries (4). Negative disables retries.
	MaxRetries int
	// RetryBaseDelay is the initial retry backoff delay. Defaults to 250ms.
	RetryBaseDelay time.Duration
	// RetryMaxDelay caps exponential retry backoff. Defaults to 10s.
	RetryMaxDelay time.Duration
	// OnChange selects how tracked locally modified files are handled.
	OnChange ChangePolicy
	// OnConflict selects how mismatched untracked or dirty collisions are
	// handled.
	OnConflict ConflictPolicy
	// Delete moves locally deleted tracked items to Proton Drive trash at
	// the end of the run (rule 5).
	Delete bool
	// MaxDelete aborts the deletion pass before trashing anything when more
	// than MaxDelete items would be trashed. Zero defaults to
	// [DefaultMaxDelete] (100); negative disables the cap.
	MaxDelete int
	// DryRun walks and compares without creating remote folders, uploading
	// files, trashing anything, or mutating the manifest store. With Delete
	// it logs and counts each item a real run would trash, and still stops
	// at MaxDelete.
	DryRun bool
	// Observer optionally receives skip, exclude, failure, and delete events.
	Observer *Observer
	// Logger receives past-tense structured diagnostic logs.
	Logger *slog.Logger
}
