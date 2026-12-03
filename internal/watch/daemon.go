package watch

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/jonreyna/neutron/internal/filter"
	"github.com/jonreyna/neutron/internal/inotify"
	"github.com/jonreyna/neutron/internal/pipeline"
)

// Daemon continuously watches a local source tree via Linux inotify and
// applies coalesced uploads, in-place Drive moves, sliding-window deletes,
// remote event polls, and periodic safety reconciles.
type Daemon struct {
	// cfg holds normalized watch configuration.
	cfg Config
	// matcher filters out user excludes and watch editor temporary files.
	matcher *filter.Matcher
	// logger records past-tense structured diagnostic logs.
	logger *slog.Logger
	// watcher reads kernel inotify events.
	watcher WatcherInterface
	// tree maps kernel watch descriptors to relative directory paths.
	tree *watchTree
	// pending holds coalesced paths awaiting quiet period or max delay.
	pending map[string]*pendingChange
	// moves holds unpaired IN_MOVED_FROM events keyed by kernel cookie.
	moves map[uint32]*pendingMove
	// delWin enforces --max-delete over a sliding time window.
	delWin deleteWindow
	// destRootID caches the resolved remote destination root folder ID.
	destRootID string
	// status tracks live watch counters written atomically to status.json.
	status Status
	// writerMu guards writerID.
	writerMu sync.Mutex
	// writerID caches the current store writer ID after first registration.
	writerID uint32
}

const (
	// flushTickInterval controls how frequently coalesced changes and rename
	// pair expirations are checked.
	flushTickInterval = 50 * time.Millisecond
	// fileChangedBackoff is the retry delay after upload.ErrFileChanged.
	fileChangedBackoff = 250 * time.Millisecond
	// eventChannelCap buffers batches read from the kernel inotify fd.
	eventChannelCap = 64
	// fallbackWatchDivisor splits sysMax in half when sysMax <= WatchMargin.
	fallbackWatchDivisor = 2
	// logKeyPath is the slog attribute key for relative paths.
	logKeyPath = "path"
	// logKeyWatchedDirs is the slog attribute key for watched directory count.
	logKeyWatchedDirs = "watched_dirs"
	// logKeyError is the slog attribute key for error details.
	logKeyError = "error"
)

// New validates cfg, compiles exclude patterns (including default editor
// temporary file excludes), and constructs a [*Daemon].
func New(cfg *Config) (*Daemon, error) {

	if cfg == nil || cfg.Source == "" {
		return nil, ErrMissingSource
	}

	if cfg.Store == nil {
		return nil, ErrMissingStore
	}

	if cfg.Backend == nil {
		return nil, ErrMissingBackend
	}

	norm := normalizeConfig(cfg)
	patterns := append(append([]string(nil), DefaultEditorExcludes()...), norm.Excludes...)
	matcher, err := filter.NewMatcher(patterns)
	if err != nil {
		return nil, fmt.Errorf("compile watch excludes: %w", err)
	}

	return &Daemon{
		cfg:     norm,
		matcher: matcher,
		logger:  norm.Logger,
		watcher: norm.Watcher,
		pending: make(map[string]*pendingChange),
		moves:   make(map[uint32]*pendingMove),
		delWin: deleteWindow{
			window:    norm.DeleteWindow,
			maxDelete: norm.MaxDelete,
		},
		status: Status{
			Profile:   norm.Profile,
			PID:       os.Getpid(),
			State:     StateStarting,
			Source:    norm.Source,
			Dest:      norm.Dest,
			StartedAt: time.Now().UTC(),
		},
	}, nil
}

// normalizeConfig fills zero fields in cfg with watch defaults.
func normalizeConfig(cfg *Config) Config {

	c := *cfg
	if c.QuietPeriod <= 0 {
		c.QuietPeriod = DefaultQuietPeriod
	}

	if c.MaxDelay <= 0 {
		c.MaxDelay = DefaultMaxDelay
	}

	if c.RemotePoll <= 0 {
		c.RemotePoll = DefaultRemotePoll
	}

	if c.ReconcileEvery <= 0 {
		c.ReconcileEvery = DefaultReconcileEvery
	}

	if c.RenamePairWindow <= 0 {
		c.RenamePairWindow = DefaultRenamePairWindow
	}

	if c.DeleteWindow <= 0 {
		c.DeleteWindow = DefaultDeleteWindow
	}

	if c.MaxDelete == 0 {
		c.MaxDelete = pipeline.DefaultMaxDelete
	}

	if c.WatchMargin <= 0 {
		c.WatchMargin = DefaultWatchMargin
	}

	if c.Logger == nil {
		c.Logger = slog.New(slog.DiscardHandler)
	}

	return c
}

// Run executes the full watch lifecycle: initial sync pass, watch tree
// setup, event loop (inotify, remote polls, safety reconciles), and clean
// shutdown flushing the store and updating status.json.
func (d *Daemon) Run(ctx context.Context) error {

	if err := d.runReconcile(ctx); err != nil {
		return err
	}

	if err := d.initWatcher(); err != nil {
		return err
	}

	d.tree = newWatchTree(d.cfg.Source, d.watcher, d.matcher, d.computeWatchBudget(), d.logger)
	if err := d.tree.watchAll(ctx); err != nil {
		d.closeWatcherQuietly(ctx)
		return fmt.Errorf("watch source tree: %w", err)
	}

	d.syncStatusFromState(ctx, StateRunning)
	if d.cfg.OnReady != nil {
		d.cfg.OnReady()
	}

	loopErr := d.runEventLoop(ctx)
	closeWatcherErr := d.watcher.Close()
	flushErr := d.cfg.Store.Flush()
	d.syncStatusFromState(ctx, StateStopped)

	if loopErr != nil && !errors.Is(loopErr, context.Canceled) {
		return errors.Join(loopErr, closeWatcherErr, flushErr)
	}

	if flushErr != nil {
		return fmt.Errorf("flush store on watch stop: %w", flushErr)
	}

	return nil
}

// initWatcher ensures d.watcher is initialized with a Linux inotify watcher
// if the caller did not supply one.
func (d *Daemon) initWatcher() error {

	if d.watcher != nil {
		return nil
	}

	w, err := inotify.New()
	if err != nil {
		return fmt.Errorf("create inotify watcher: %w", err)
	}

	d.watcher = w

	return nil
}

// closeWatcherQuietly closes d.watcher and logs any non-closed error.
func (d *Daemon) closeWatcherQuietly(ctx context.Context) {

	if err := d.watcher.Close(); err != nil && !errors.Is(err, inotify.ErrClosed) {
		d.logger.WarnContext(ctx, "failed to close watch descriptor", slog.String(logKeyError, err.Error()))
	}
}

// computeWatchBudget returns the maximum number of directory watches allowed.
func (d *Daemon) computeWatchBudget() int {

	if d.cfg.MaxWatches > 0 {
		return d.cfg.MaxWatches
	}

	sysMax, err := inotify.MaxUserWatches()
	if err != nil || sysMax <= d.cfg.WatchMargin {
		return max(sysMax/fallbackWatchDivisor, 1)
	}

	return sysMax - d.cfg.WatchMargin
}

// runEventLoop starts the kernel reader goroutine, dispatches events and
// periodic timers until ctx is canceled, and waits for the reader to exit.
func (d *Daemon) runEventLoop(ctx context.Context) error {

	evCh := make(chan []inotify.Event, eventChannelCap)
	errCh := make(chan error, 1)

	var readerWG sync.WaitGroup
	readerWG.Go(func() {
		d.readWatcherLoop(evCh, errCh)
	})

	stopWatcher := context.AfterFunc(ctx, func() {
		d.closeWatcherQuietly(ctx)
	})
	defer func() {
		stopWatcher()
		d.closeWatcherQuietly(ctx)
		readerWG.Wait()
	}()

	return d.selectLoop(ctx, evCh, errCh)
}

// readWatcherLoop reads batches from d.watcher until d.watcher is closed.
func (d *Daemon) readWatcherLoop(evCh chan<- []inotify.Event, errCh chan<- error) {

	buf := make([]byte, inotify.ReadBufSize)
	for {
		evs, err := d.watcher.ReadEvents(buf)
		if err != nil {
			if !errors.Is(err, inotify.ErrClosed) {
				errCh <- err
			}

			return
		}

		if len(evs) > 0 {
			evCh <- evs
		}
	}
}

// selectLoop multiplexes inotify batches, coalescing flushes, remote event
// polls, periodic safety reconciles, and context cancellation.
func (d *Daemon) selectLoop(
	ctx context.Context,
	evCh <-chan []inotify.Event,
	errCh <-chan error,
) error {

	flushTicker := time.NewTicker(flushTickInterval)
	defer flushTicker.Stop()

	remoteTicker := time.NewTicker(d.cfg.RemotePoll)
	defer remoteTicker.Stop()

	reconcileTicker := time.NewTicker(d.cfg.ReconcileEvery)
	defer reconcileTicker.Stop()

	for {
		err := d.selectOnce(ctx, evCh, errCh, flushTicker.C, remoteTicker.C, reconcileTicker.C)
		if err != nil {
			return err
		}
	}
}

// selectOnce waits for and handles one event or timer tick.
func (d *Daemon) selectOnce(
	ctx context.Context,
	evCh <-chan []inotify.Event,
	errCh <-chan error,
	flushC <-chan time.Time,
	remoteC <-chan time.Time,
	reconcileC <-chan time.Time,
) error {

	select {
	case <-ctx.Done():
		return fmt.Errorf("watch canceled: %w", ctx.Err())
	case readErr := <-errCh:
		return fmt.Errorf("read watch events: %w", readErr)
	case evs := <-evCh:
		return d.handleEventBatch(ctx, evs)
	case now := <-flushC:
		return d.flushDueWork(ctx, now)
	case <-remoteC:
		return d.pollRemoteEvents(ctx)
	case <-reconcileC:
		return d.runReconcile(ctx)
	}
}

// syncStatusFromState snapshots counters, unwatched subtrees, and paused
// deletions to status.json.
func (d *Daemon) syncStatusFromState(ctx context.Context, state string) {

	d.status.State = state
	if d.tree != nil {
		d.status.WatchedDirs = d.tree.watchedCount()
		d.status.UnwatchedSubtrees = d.tree.unwatchedSubtrees()
	}

	d.status.DeletesPaused = d.delWin.paused
	d.status.PausedDeletes = append([]string(nil), d.delWin.pausedPaths...)
	if err := WriteStatus(d.cfg.StateDir, &d.status); err != nil {
		d.logger.WarnContext(ctx, "failed to write watch status", slog.String(logKeyError, err.Error()))
	}
}
