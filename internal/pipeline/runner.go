package pipeline

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/drive/nodes"
	"github.com/jonreyna/neutron/internal/drive/upload"
	"github.com/jonreyna/neutron/internal/store"
	"github.com/jonreyna/neutron/internal/syncx"
)

// Runner executes concurrent directory-by-directory one-way sync passes using
// folder, prepare, and send worker pools bounded by a [syncx.Weighted] byte
// budget.
type Runner struct {
	// source is the local root directory path.
	source string
	// dest is the remote Drive destination path.
	dest string
	// scanner reads one local directory at a time.
	scanner ScannerInterface
	// store is the manifest store updated on every synced item.
	store *store.Store
	// backend performs remote Drive operations.
	backend BackendInterface
	// folderWorkers is the folder worker pool size.
	folderWorkers int
	// fileWorkers is the send worker pool size.
	fileWorkers int
	// prepareWorkers is the prepare worker pool size.
	prepareWorkers int
	// maxBufferBytes caps prepared and streaming bytes in flight.
	maxBufferBytes int64
	// maxRetries caps transient retries per folder or file.
	maxRetries int
	// retryBaseDelay is the initial retry backoff delay.
	retryBaseDelay time.Duration
	// retryMaxDelay caps exponential retry backoff.
	retryMaxDelay time.Duration
	// onChange controls rule 2 (locally modified tracked files).
	onChange ChangePolicy
	// onConflict controls rules 3 and 4 (mismatched conflicts).
	onConflict ConflictPolicy
	// delete enables rule 5 trashing of locally deleted tracked items.
	delete bool
	// maxDelete caps items trashed in one run; 0 disables the cap.
	maxDelete int
	// dryRun disables remote writes and store mutations.
	dryRun bool
	// observer receives optional progress callbacks.
	observer *Observer
	// logger records structured past-tense logs.
	logger *slog.Logger
}

const (
	// DefaultFolderWorkers is the default folder worker concurrency.
	DefaultFolderWorkers = 8
	// DefaultFileWorkers is the default file upload worker concurrency. On a
	// paid account 32 workers uploaded small files about twice as fast as
	// 12, and 64 drew enough rate limiting to be slower than 32.
	DefaultFileWorkers = 32
	// DefaultMaxBufferBytes is the default 256 MiB in-flight byte budget.
	DefaultMaxBufferBytes int64 = 256 << 20
	// DefaultMaxRetries is the default transient retry cap per item.
	DefaultMaxRetries = 4
	// defaultRetryBaseDelay is the initial retry backoff delay.
	defaultRetryBaseDelay = 250 * time.Millisecond
	// defaultRetryMaxDelay caps exponential retry backoff.
	defaultRetryMaxDelay = 10 * time.Second
	// prepQueueMultiplier sizes prepCh relative to fileWorkers.
	prepQueueMultiplier = 4
	// minPrepQueue is the minimum bounded prepCh capacity.
	minPrepQueue = 64
	// sendQueueMultiplier sizes sendCh relative to fileWorkers.
	sendQueueMultiplier = 2
	// minSendQueue is the minimum bounded sendCh capacity.
	minSendQueue = 32
	// maxRetryShift caps bit shifting in exponential backoff.
	maxRetryShift = 16
	// logKeyPath is the slog attribute key for relative paths.
	logKeyPath = "path"
	// logKeyNodeID is the slog attribute key for remote Drive node IDs.
	logKeyNodeID = "node_id"
	// logKeyError is the slog attribute key for error details.
	logKeyError = "error"
)

// New validates cfg and constructs a [*Runner].
func New(cfg *Config) (*Runner, error) {

	if cfg == nil || cfg.Backend == nil {
		return nil, ErrMissingBackend
	}

	if cfg.Scanner == nil {
		return nil, ErrMissingScanner
	}

	if cfg.Store == nil {
		return nil, ErrMissingStore
	}

	folderWorkers := positiveIntOr(cfg.FolderWorkers, DefaultFolderWorkers)
	fileWorkers := positiveIntOr(cfg.FileWorkers, DefaultFileWorkers)
	prepareWorkers := positiveIntOr(cfg.PrepareWorkers, fileWorkers)
	maxBuffer := positiveInt64Or(cfg.MaxBufferBytes, DefaultMaxBufferBytes)
	maxRetries := normalizeRetries(cfg.MaxRetries)
	maxDelete := normalizeMaxDelete(cfg.MaxDelete)
	retryBase := positiveDurationOr(cfg.RetryBaseDelay, defaultRetryBaseDelay)
	retryMax := max(positiveDurationOr(cfg.RetryMaxDelay, defaultRetryMaxDelay), retryBase)

	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	return &Runner{
		source:         cfg.Source,
		dest:           cfg.Dest,
		scanner:        cfg.Scanner,
		store:          cfg.Store,
		backend:        cfg.Backend,
		folderWorkers:  folderWorkers,
		fileWorkers:    fileWorkers,
		prepareWorkers: prepareWorkers,
		maxBufferBytes: maxBuffer,
		maxRetries:     maxRetries,
		retryBaseDelay: retryBase,
		retryMaxDelay:  retryMax,
		onChange:       cfg.OnChange,
		onConflict:     cfg.OnConflict,
		delete:         cfg.Delete,
		maxDelete:      maxDelete,
		dryRun:         cfg.DryRun,
		observer:       cfg.Observer,
		logger:         logger,
	}, nil
}

// Run executes one complete sync pass from Source to Dest, flushing the
// manifest store before returning even on quota, CAPTCHA, or cancellation.
func (r *Runner) Run(ctx context.Context) (Summary, error) {

	destMode := nodes.ResolveCreate
	if r.dryRun {
		destMode = nodes.ResolveExisting
	}

	rootNode, err := r.backend.ResolveDest(ctx, r.dest, destMode)
	if err != nil {
		return Summary{}, fmt.Errorf("resolve sync destination: %w", err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	st := r.newRunState(rootNode.ID, cancel)
	stopAfter := context.AfterFunc(runCtx, st.dirs.close)
	defer stopAfter()

	st.markOwnTouched(rootNode.ID)
	if evErr := r.syncEventsBeforeWalk(runCtx, st, rootNode.ID); evErr != nil {
		return st.snapshot(), evErr
	}

	r.runWorkerPools(runCtx, st)
	r.retryChangedFiles(runCtx, st)
	deleteErr := r.runDeletePass(runCtx, st)
	cursorErr := r.advanceEventCursorAfterWalk(runCtx, st, rootNode.ID)

	flushErr := r.flushStore()
	summary := st.snapshot()

	if fatalErr := st.fatal(); fatalErr != nil {
		return summary, errors.Join(fatalErr, flushErr)
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		return summary, errors.Join(fmt.Errorf("sync canceled: %w", ctxErr), flushErr)
	}

	if finalErr := errors.Join(deleteErr, cursorErr, flushErr); finalErr != nil {
		return summary, finalErr
	}

	return summary, nil
}

// normalizeMaxDelete converts cfg.MaxDelete (0 -> DefaultMaxDelete, < 0 ->
// unlimited 0, > 0 -> value).
func normalizeMaxDelete(v int) int {

	if v < 0 {
		return 0
	}

	if v == 0 {
		return DefaultMaxDelete
	}

	return v
}

// newRunState initializes the per-run queues, byte budget, and root task.
func (r *Runner) newRunState(rootNodeID string, cancel context.CancelFunc) *runState {

	prepCap := max(r.fileWorkers*prepQueueMultiplier, minPrepQueue)
	sendCap := max(r.fileWorkers*sendQueueMultiplier, minSendQueue)

	var ownTouched map[string]struct{}
	if _, hasEvents := r.backend.(EventBackendInterface); hasEvents {
		ownTouched = make(map[string]struct{})
	}

	return &runState{
		dirs:       newDirQueue(&dirTask{relDir: "", knownNodeID: rootNodeID}),
		prepCh:     make(chan fileTask, prepCap),
		sendCh:     make(chan preparedJob, sendCap),
		budget:     syncx.NewWeighted(r.maxBufferBytes),
		cancel:     cancel,
		writerIDs:  make(map[cryptomodel.WriterIdentity]uint32),
		ownTouched: ownTouched,
	}
}

// runWorkerPools runs folder, prepare, and send workers with ordered stage
// shutdown so every goroutine exits before Run returns.
func (r *Runner) runWorkerPools(ctx context.Context, st *runState) {

	var (
		folderWG sync.WaitGroup
		prepWG   sync.WaitGroup
		sendWG   sync.WaitGroup
	)

	for range r.fileWorkers {
		sendWG.Go(func() { r.sendWorker(ctx, st) })
	}

	for range r.prepareWorkers {
		prepWG.Go(func() { r.prepareWorker(ctx, st) })
	}

	for range r.folderWorkers {
		folderWG.Go(func() { r.folderWorker(ctx, st) })
	}

	folderWG.Wait()
	close(st.prepCh)

	prepWG.Wait()
	close(st.sendCh)

	sendWG.Wait()
}

// flushStore flushes pending journal writes when not in dry-run mode.
func (r *Runner) flushStore() error {

	if r.dryRun {
		return nil
	}

	if err := r.store.Flush(); err != nil {
		return fmt.Errorf("flush manifest store: %w", err)
	}

	return nil
}

// registerWriterID returns the cached 1-based store writer ID for w.
func (r *Runner) registerWriterID(st *runState, w cryptomodel.WriterIdentity) (uint32, error) {

	if w.Tool == "" && w.Model == "" && w.Format == 0 {
		return 0, nil
	}

	st.writerMu.Lock()
	defer st.writerMu.Unlock()

	if id, ok := st.writerIDs[w]; ok {
		return id, nil
	}

	id, err := r.store.RegisterWriter(store.WriterInfo{
		Tool:   w.Tool,
		Model:  w.Model,
		Format: w.Format,
	})
	if err != nil {
		return 0, fmt.Errorf("register writer: %w", err)
	}

	st.writerIDs[w] = id

	return id, nil
}

// externalWriterID returns the cached 1-based store writer ID for adopted
// external files.
func (r *Runner) externalWriterID(st *runState) (uint32, error) {

	st.writerMu.Lock()
	defer st.writerMu.Unlock()

	if st.externalWriterID != 0 {
		return st.externalWriterID, nil
	}

	id, err := r.store.RegisterWriter(store.WriterInfo{External: true})
	if err != nil {
		return 0, fmt.Errorf("register external writer: %w", err)
	}

	st.externalWriterID = id

	return id, nil
}

// retryTransient executes op up to 1+r.maxRetries times on retryable errors,
// stopping immediately on fatal errors, conflicts, not-found, ErrFileChanged,
// or context cancellation.
func (r *Runner) retryTransient(ctx context.Context, st *runState, op func() error) error {

	for attempt := 0; ; attempt++ {
		err := op()
		if err == nil {
			return nil
		}

		if isFatalError(err) {
			st.tripFatal(err)
			return err
		}

		if !isRetryableError(err) || attempt >= r.maxRetries || ctx.Err() != nil {
			return err
		}

		if waitErr := r.sleepBackoff(ctx, attempt); waitErr != nil {
			return waitErr
		}
	}
}

// sleepBackoff waits for exponential backoff or returns ctx.Err() if
// canceled.
func (r *Runner) sleepBackoff(ctx context.Context, attempt int) error {

	shift := min(max(attempt, 0), maxRetryShift)
	delay := r.retryBaseDelay << uint(shift)
	if delay <= 0 || delay > r.retryMaxDelay {
		delay = r.retryMaxDelay
	}

	timer := time.NewTimer(delay)
	defer timer.Stop()

	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("retry backoff canceled: %w", ctx.Err())
	}
}

// recordFailure stores f on st and notifies r.observer when configured.
func (r *Runner) recordFailure(st *runState, f Failure) {

	st.addFailure(f)
	if r.observer != nil && r.observer.OnFailure != nil {
		r.observer.OnFailure(f)
	}
}

// isFatalError reports errors that must halt the entire sync run at once.
func isFatalError(err error) bool {

	return errors.Is(err, api.ErrQuotaExceeded) || errors.Is(err, api.ErrHumanVerification)
}

// isRetryableError reports whether err is a transient error worth retrying.
func isRetryableError(err error) bool {

	if err == nil || isFatalError(err) || isNonRetryableSentinel(err) {
		return false
	}

	if _, isConflict := errors.AsType[*api.ConflictError](err); isConflict {
		return false
	}

	if apiErr, ok := errors.AsType[*api.Error](err); ok {
		return apiErr.Status == 0 ||
			apiErr.Status == http.StatusTooManyRequests ||
			apiErr.Status >= http.StatusInternalServerError
	}

	return true
}

// isNonRetryableSentinel reports non-transient sentinel errors that should
// not be retried by the pipeline.
func isNonRetryableSentinel(err error) bool {

	return errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, api.ErrNotFound) ||
		errors.Is(err, api.ErrUnauthorized) ||
		errors.Is(err, upload.ErrFileChanged)
}

// positiveIntOr returns v when positive, otherwise fallback.
func positiveIntOr(v, fallback int) int {

	if v > 0 {
		return v
	}

	return fallback
}

// positiveInt64Or returns v when positive, otherwise fallback.
func positiveInt64Or(v, fallback int64) int64 {

	if v > 0 {
		return v
	}

	return fallback
}

// positiveDurationOr returns v when positive, otherwise fallback.
func positiveDurationOr(v, fallback time.Duration) time.Duration {

	if v > 0 {
		return v
	}

	return fallback
}

// normalizeRetries converts zero to DefaultMaxRetries and negative to zero.
func normalizeRetries(v int) int {

	if v < 0 {
		return 0
	}

	if v == 0 {
		return DefaultMaxRetries
	}

	return v
}
