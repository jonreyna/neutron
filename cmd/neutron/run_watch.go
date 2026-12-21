package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/filter"
	"github.com/jonreyna/neutron/internal/pace"
	"github.com/jonreyna/neutron/internal/pipeline"
	"github.com/jonreyna/neutron/internal/profile"
	"github.com/jonreyna/neutron/internal/store"
	"github.com/jonreyna/neutron/internal/watch"
)

const (
	// watchShutdownSnapshotTimeout bounds the final state snapshot upload on
	// clean watch shutdown so systemd stop finishes promptly.
	watchShutdownSnapshotTimeout = 5 * time.Second
	// watchStartupBaseBackoff is the initial wait before retrying watch
	// startup after a transient network, DNS, or server error.
	watchStartupBaseBackoff = 2 * time.Second
	// watchStartupMaxBackoff caps exponential backoff between watch startup
	// retry attempts.
	watchStartupMaxBackoff = 30 * time.Second
	// watchStartupBackoffFactor doubles the startup retry delay after each
	// transient failure.
	watchStartupBackoffFactor = 2
	// watchStartupDisableJitter disables pace jitter in tests that override
	// watchStartupBackoff.
	watchStartupDisableJitter = -1
	// watchLogKeyAttempt is the slog attribute key for startup retry counts.
	watchLogKeyAttempt = "attempt"
	// watchLogKeyBackoff is the slog attribute key for startup retry delays.
	watchLogKeyBackoff = "backoff"
	// watchLogKeyError is the slog attribute key for watch error details.
	watchLogKeyError = "error"
)

// errInvalidWatchFlag reports an invalid or out-of-range flag on
// "neutron watch".
var errInvalidWatchFlag = errors.New("invalid watch flag")

// runWatch parses flags, acquires the exclusive profile lock, wires the
// Drive clients and manifest store, and runs the continuous inotify watch
// daemon until ctx is canceled.
func runWatch(ctx context.Context, args []string, proc *process) error {

	opts, setFlags, err := parseWatchFlags(args, proc.stderr)
	if err != nil {
		return err
	}

	prof, err := newProfile(opts.sync.profile, proc)
	if err != nil {
		return errorUsage(err)
	}

	if mergeErr := mergeWatchProfileConfig(prof, proc.getenv, &opts, setFlags); mergeErr != nil {
		return mergeErr
	}

	if valErr := validateWatchOptions(&opts, prof.StateDir); valErr != nil {
		return errorUsage(valErr)
	}

	excludes, err := loadWatchExcludePatterns(&opts.sync, prof.StateDir)
	if err != nil {
		return errorUsage(err)
	}

	lock, err := prof.Lock()
	if err != nil {
		return fmt.Errorf("acquire profile lock: %w", err)
	}

	runErr := executeWatchRun(ctx, prof, &opts, excludes, proc)
	relErr := lock.Release()
	if runErr != nil {
		return errors.Join(runErr, relErr)
	}

	if relErr != nil {
		return fmt.Errorf("release profile lock: %w", relErr)
	}

	return nil
}

// parseWatchFlags parses flags for "neutron watch" and tracks explicitly set
// flag names so CLI flags override profile JSON defaults.
func parseWatchFlags(args []string, stderr io.Writer) (watchOptions, map[string]bool, error) {

	opts := watchOptions{
		sync: syncOptions{
			profile:            profile.DefaultName,
			onChangeRaw:        policyRevision,
			onConflictRaw:      policySkip,
			maxDelete:          pipeline.DefaultMaxDelete,
			concurrencyFolders: pipeline.DefaultFolderWorkers,
			concurrencyFiles:   pipeline.DefaultFileWorkers,
			concurrencyBlocks:  pace.DefaultStorageInitial,
			maxBufferBytes:     pipeline.DefaultMaxBufferBytes,
		},
		quietPeriod:    watch.DefaultQuietPeriod,
		maxDelay:       watch.DefaultMaxDelay,
		remotePoll:     watch.DefaultRemotePoll,
		reconcileEvery: watch.DefaultReconcileEvery,
	}

	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	registerWatchFlags(fs, &opts)

	if err := fs.Parse(args); err != nil {
		return watchOptions{}, nil, errorUsage(fmt.Errorf("parse watch flags: %w", err))
	}

	if fs.NArg() > 0 {
		return watchOptions{}, nil, errorUsage(fmt.Errorf("watch: %w %q", errUnexpectedArgument, fs.Arg(0)))
	}

	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	return opts, setFlags, nil
}

// registerWatchFlags attaches all "neutron watch" flags to fs.
func registerWatchFlags(fs *flag.FlagSet, opts *watchOptions) {

	registerSyncFlags(fs, &opts.sync)
	fs.DurationVar(&opts.quietPeriod, "quiet-period", opts.quietPeriod, "coalescing quiet delay before upload")
	fs.DurationVar(&opts.maxDelay, "max-delay", opts.maxDelay, "maximum wait for a continuously modified file")
	fs.DurationVar(&opts.remotePoll, "remote-poll", opts.remotePoll, "Drive remote event poll interval (>= 30s)")
	fs.DurationVar(&opts.reconcileEvery, "reconcile-every", opts.reconcileEvery, "full safety reconcile interval")
}

// mergeWatchProfileConfig loads optional profile JSON defaults into opts.
func mergeWatchProfileConfig(
	prof profile.Profile,
	getenv func(string) string,
	opts *watchOptions,
	setFlags map[string]bool,
) error {

	cfg, found, err := prof.ReadConfig(getenv)
	if err != nil {
		return fmt.Errorf("load profile config: %w", err)
	}

	if !found {
		return nil
	}

	applyStringDefaults(&cfg, &opts.sync, setFlags)
	applyNumericDefaults(&cfg, &opts.sync, setFlags)

	return applyWatchDurationDefaults(&cfg, opts, setFlags)
}

// applyWatchDurationDefaults merges optional watch duration strings from cfg.
func applyWatchDurationDefaults(cfg *profile.FileConfig, opts *watchOptions, setFlags map[string]bool) error {

	pairs := []struct {
		dst      *time.Duration
		raw      string
		flagName string
	}{
		{dst: &opts.quietPeriod, raw: cfg.QuietPeriod, flagName: "quiet-period"},
		{dst: &opts.maxDelay, raw: cfg.MaxDelay, flagName: "max-delay"},
		{dst: &opts.remotePoll, raw: cfg.RemotePoll, flagName: "remote-poll"},
		{dst: &opts.reconcileEvery, raw: cfg.ReconcileEvery, flagName: "reconcile-every"},
	}

	for _, p := range pairs {
		if setFlags[p.flagName] || p.raw == "" {
			continue
		}

		d, err := time.ParseDuration(p.raw)
		if err != nil {
			return fmt.Errorf("%w: parse profile %s %q: %w", errInvalidWatchFlag, p.flagName, p.raw, err)
		}

		*p.dst = d
	}

	return nil
}

// validateWatchOptions validates shared sync options plus watch intervals.
func validateWatchOptions(opts *watchOptions, stateDir string) error {

	if err := validateSyncOptions(&opts.sync, stateDir); err != nil {
		return err
	}

	if opts.quietPeriod <= 0 {
		return fmt.Errorf("%w: --quiet-period must be positive", errInvalidWatchFlag)
	}

	if opts.maxDelay < opts.quietPeriod {
		return fmt.Errorf("%w: --max-delay must be >= --quiet-period", errInvalidWatchFlag)
	}

	if opts.remotePoll < watch.MinRemotePoll {
		return fmt.Errorf("%w: --remote-poll must be at least %s", errInvalidWatchFlag, watch.MinRemotePoll)
	}

	if opts.reconcileEvery <= 0 {
		return fmt.Errorf("%w: --reconcile-every must be positive", errInvalidWatchFlag)
	}

	return nil
}

// loadWatchExcludePatterns collects an automatic state-dir exclusion (when
// neutron's state sits inside --source) plus user excludes from --exclude-from
// and --exclude (watch.New always adds default editor and remote state
// excludes).
func loadWatchExcludePatterns(opts *syncOptions, stateDir string) ([]string, error) {

	var patterns []string
	if statePat := stateDirExcludePattern(opts.source, stateDir); statePat != "" {
		patterns = append(patterns, statePat)
	}

	if opts.excludeFrom != "" {
		filePats, err := filter.ParseExcludeFile(opts.excludeFrom)
		if err != nil {
			return nil, fmt.Errorf("load --exclude-from: %w", err)
		}

		patterns = append(patterns, filePats...)
	}

	patterns = append(patterns, opts.excludes...)

	return patterns, nil
}

// executeWatchRun loads the session, wires the Drive clients and store, and
// runs the watch daemon until ctx is canceled.
func executeWatchRun(
	ctx context.Context,
	prof profile.Profile,
	opts *watchOptions,
	excludes []string,
	proc *process,
) error {

	session, err := prof.ReadSession(ctx)
	if err != nil {
		return fmt.Errorf("load session: %w", err)
	}

	defer account.ClearSession(&session)

	clientUID, err := prof.ClientUID()
	if err != nil {
		return fmt.Errorf("load client UID: %w", err)
	}

	acct, err := buildWatchAccountClient(prof, session, &opts.sync, proc)
	if err != nil {
		return err
	}

	logger := proc.diagnosticLogger()
	clients, err := buildWatchSyncClients(ctx, acct, clientUID, proc, logger)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return nil
		}

		return err
	}

	st, err := store.Open(prof.StateDir)
	if err != nil {
		return fmt.Errorf("open manifest store: %w", err)
	}

	runErr := runWatchDaemon(ctx, prof, opts, excludes, clients, st, proc)
	closeErr := st.Close()
	if runErr != nil {
		return errors.Join(runErr, closeErr)
	}

	if closeErr != nil {
		return fmt.Errorf("close manifest store: %w", closeErr)
	}

	uploadWatchShutdownSnapshot(ctx, prof, clients, logger)

	return nil
}

// buildWatchSyncClients unlocks account keys and wires the Drive clients for
// watch mode, retrying transient startup network or server errors with
// capped exponential backoff until ctx is canceled.
func buildWatchSyncClients(
	ctx context.Context,
	acct *account.Client,
	clientUID string,
	proc *process,
	logger *slog.Logger,
) (*syncClients, error) {

	baseBackoff := watchStartupBaseBackoff
	maxBackoff := watchStartupMaxBackoff
	if proc != nil && proc.watchStartupBackoff > 0 {
		baseBackoff = proc.watchStartupBackoff
		maxBackoff = max(baseBackoff, proc.watchStartupBackoff*watchStartupBackoffFactor)
	}

	return retryWatchStartup(
		ctx,
		baseBackoff,
		maxBackoff,
		logger,
		func(callCtx context.Context) (*syncClients, error) {
			return buildSyncClients(callCtx, acct, clientUID, logger)
		},
	)
}

// retryWatchStartup repeats build with capped exponential backoff while it
// returns a transient startup error and ctx stays active.
func retryWatchStartup(
	ctx context.Context,
	baseBackoff time.Duration,
	maxBackoff time.Duration,
	logger *slog.Logger,
	build func(context.Context) (*syncClients, error),
) (*syncClients, error) {

	delay := baseBackoff
	attempt := 0

	for {
		clients, err := build(ctx)
		if err == nil {
			return clients, nil
		}

		if ctx.Err() != nil {
			return nil, fmt.Errorf("watch startup canceled: %w", ctx.Err())
		}

		if !isTransientWatchStartupError(ctx, err) {
			return nil, err
		}

		attempt++
		logger.WarnContext(
			ctx,
			"deferred watch startup after transient error",
			slog.Int(watchLogKeyAttempt, attempt),
			slog.Duration(watchLogKeyBackoff, delay),
			slog.String(watchLogKeyError, err.Error()),
		)

		if err := waitWatchRetry(ctx, delay); err != nil {
			return nil, err
		}

		delay = min(delay*watchStartupBackoffFactor, maxBackoff)
	}
}

// waitWatchRetry sleeps for delay or returns early when ctx is canceled.
func waitWatchRetry(ctx context.Context, delay time.Duration) error {

	timer := time.NewTimer(delay)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return fmt.Errorf("watch startup canceled: %w", ctx.Err())
	case <-timer.C:
		return nil
	}
}

// isTransientWatchStartupError reports whether err is a transient network,
// DNS, timeout, rate-limit, or 5xx error worth retrying during watch
// startup.
func isTransientWatchStartupError(ctx context.Context, err error) bool {

	if err == nil || ctx.Err() != nil || exitCodeOf(err) != exitFailed {
		return false
	}

	if apiErr, ok := errors.AsType[*api.Error](err); ok {
		return apiErr.Status == http.StatusTooManyRequests || apiErr.Status >= http.StatusInternalServerError
	}

	return isTransientTransportError(err)
}

// isTransientTransportError reports whether err wraps a transient network,
// DNS, timeout, or truncated-stream transport error.
func isTransientTransportError(err error) bool {

	if _, ok := errors.AsType[*net.DNSError](err); ok {
		return true
	}

	if _, ok := errors.AsType[*net.OpError](err); ok {
		return true
	}

	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}

	if urlErr, ok := errors.AsType[*url.Error](err); ok {
		return urlErr.Timeout()
	}

	return false
}

// uploadWatchShutdownSnapshot uploads a final state snapshot after watch
// exits cleanly, using a short detached timeout so a network outage does
// not fail shutdown.
func uploadWatchShutdownSnapshot(
	ctx context.Context,
	prof profile.Profile,
	clients *syncClients,
	logger *slog.Logger,
) {

	snapCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), watchShutdownSnapshotTimeout)
	defer cancel()

	if err := uploadStateSnapshot(snapCtx, prof, clients.nodes, clients.uploader); err != nil {
		logger.WarnContext(
			snapCtx,
			"failed to upload state snapshot on watch stop",
			slog.String(watchLogKeyError, err.Error()),
		)
	}
}

// buildWatchAccountClient constructs the paced account client for watch mode.
func buildWatchAccountClient(
	prof profile.Profile,
	session account.Session,
	opts *syncOptions,
	proc *process,
) (*account.Client, error) {

	apiMax := max(opts.concurrencyFiles, pace.DefaultAPIMax)
	storageMax := max(opts.concurrencyBlocks, pace.DefaultStorageMax)
	gateCfg := &pace.Config{
		API:     pace.DomainConfig{Initial: opts.concurrencyFiles, Max: apiMax},
		Storage: pace.DomainConfig{Initial: opts.concurrencyBlocks, Max: storageMax},
	}
	if proc != nil && proc.watchStartupBackoff > 0 {
		gateCfg.BaseBackoff = proc.watchStartupBackoff
		gateCfg.MaxBackoff = proc.watchStartupBackoff
		gateCfg.MaxJitter = watchStartupDisableJitter
	}

	gate := pace.NewGate(gateCfg)

	httpClient := &http.Client{Timeout: syncHTTPTimeout, Transport: proc.transport}
	apiCfg := newAPIConfig(opts.apiURL, httpClient)
	apiCfg.Gate = gate

	acct, err := account.NewClient(session, &account.ClientConfig{
		API: apiCfg,
		RefreshHook: func(ctx context.Context, rotated account.Session) error {
			defer account.ClearSession(&rotated)
			return prof.WriteSession(ctx, rotated)
		},
	})
	if err != nil {
		return nil, fmt.Errorf("create account client: %w", err)
	}

	return acct, nil
}

// runWatchDaemon checks known-bad writers, builds a watch.Daemon, and runs it.
func runWatchDaemon(
	ctx context.Context,
	prof profile.Profile,
	opts *watchOptions,
	excludes []string,
	clients *syncClients,
	st *store.Store,
	proc *process,
) error {

	if err := warnKnownBadWriters(proc.stderr, st, proc.activeQuirks()); err != nil {
		return err
	}

	daemon, err := watch.New(&watch.Config{
		Profile:        prof.Name,
		Source:         opts.sync.source,
		Dest:           opts.sync.dest,
		StateDir:       prof.StateDir,
		Store:          st,
		Backend:        clients.backend,
		Excludes:       excludes,
		FolderWorkers:  opts.sync.concurrencyFolders,
		FileWorkers:    opts.sync.concurrencyFiles,
		MaxBufferBytes: opts.sync.maxBufferBytes,
		OnChange:       opts.sync.onChange,
		OnConflict:     opts.sync.onConflict,
		Delete:         opts.sync.deleteItems,
		MaxDelete:      opts.sync.maxDelete,
		QuietPeriod:    opts.quietPeriod,
		MaxDelay:       opts.maxDelay,
		RemotePoll:     opts.remotePoll,
		ReconcileEvery: opts.reconcileEvery,
		Logger:         proc.diagnosticLogger(),
		OnReconcile: func(reconcileCtx context.Context) error {
			return uploadStateSnapshot(reconcileCtx, prof, clients.nodes, clients.uploader)
		},
	})
	if err != nil {
		return fmt.Errorf("create watch daemon: %w", err)
	}

	if err := daemon.Run(ctx); err != nil {
		return fmt.Errorf("run watch daemon: %w", err)
	}

	return nil
}
