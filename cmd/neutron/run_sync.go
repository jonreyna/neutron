package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/drive/download"
	"github.com/jonreyna/neutron/internal/drive/events"
	"github.com/jonreyna/neutron/internal/drive/nodes"
	"github.com/jonreyna/neutron/internal/drive/upload"
	"github.com/jonreyna/neutron/internal/filter"
	"github.com/jonreyna/neutron/internal/pace"
	"github.com/jonreyna/neutron/internal/pipeline"
	"github.com/jonreyna/neutron/internal/profile"
	"github.com/jonreyna/neutron/internal/report"
	"github.com/jonreyna/neutron/internal/store"
	"github.com/jonreyna/neutron/internal/walk"
)

const (
	// syncHTTPTimeout bounds individual HTTP round trips during sync.
	syncHTTPTimeout = 2 * time.Minute
	// policyRevision names the revision policy on --on-change and --on-conflict.
	policyRevision = "revision"
	// policySkip names the skip policy on --on-change and --on-conflict.
	policySkip = "skip"
)

// errInvalidSyncFlag reports an invalid or missing flag on "neutron sync".
var errInvalidSyncFlag = errors.New("invalid sync flag")

// errSyncItemsFailed reports that one or more files or folders failed during
// a sync run (maps to exit code 1).
var errSyncItemsFailed = errors.New("sync items failed")

// runSync parses flags, acquires the exclusive profile lock, wires the Drive
// client and pipeline, runs one sync pass, and prints a past-tense summary.
func runSync(ctx context.Context, args []string, proc *process) error {

	opts, setFlags, err := parseSyncFlags(args, proc.stderr)
	if err != nil {
		return err
	}

	prof, err := newProfile(opts.profile, proc)
	if err != nil {
		return errorUsage(err)
	}

	if mergeErr := mergeProfileConfig(prof, proc.getenv, &opts, setFlags); mergeErr != nil {
		return mergeErr
	}

	if valErr := validateSyncOptions(&opts, prof.StateDir); valErr != nil {
		return errorUsage(valErr)
	}

	matcher, err := buildExcludeMatcher(&opts, prof.StateDir)
	if err != nil {
		return errorUsage(err)
	}

	lock, err := prof.Lock()
	if err != nil {
		return fmt.Errorf("acquire profile lock: %w", err)
	}

	runErr := executeSyncRun(ctx, prof, &opts, matcher, proc)
	relErr := lock.Release()
	if runErr != nil {
		return errors.Join(runErr, relErr)
	}

	if relErr != nil {
		return fmt.Errorf("release profile lock: %w", relErr)
	}

	return nil
}

// parseSyncFlags parses flags for "neutron sync" and records which flags were
// explicitly set on the command line so they override profile config defaults.
func parseSyncFlags(args []string, stderr io.Writer) (syncOptions, map[string]bool, error) {

	opts := syncOptions{
		profile:            profile.DefaultName,
		onChangeRaw:        policyRevision,
		onConflictRaw:      policySkip,
		maxDelete:          pipeline.DefaultMaxDelete,
		concurrencyFolders: pipeline.DefaultFolderWorkers,
		concurrencyFiles:   pipeline.DefaultFileWorkers,
		concurrencyBlocks:  pace.DefaultStorageInitial,
		maxBufferBytes:     pipeline.DefaultMaxBufferBytes,
	}

	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	fs.SetOutput(stderr)
	registerSyncFlags(fs, &opts)

	if err := fs.Parse(args); err != nil {
		return syncOptions{}, nil, errorUsage(fmt.Errorf("parse sync flags: %w", err))
	}

	if fs.NArg() > 0 {
		return syncOptions{}, nil, errorUsage(fmt.Errorf("sync: %w %q", errUnexpectedArgument, fs.Arg(0)))
	}

	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	return opts, setFlags, nil
}

// registerSyncFlags attaches all "neutron sync" CLI flags to fs.
func registerSyncFlags(fs *flag.FlagSet, opts *syncOptions) {

	fs.StringVar(&opts.profile, "profile", opts.profile, "profile name")
	fs.StringVar(&opts.source, "source", "", "local source directory to back up")
	fs.StringVar(&opts.dest, "dest", "", "remote Proton Drive destination under /my-files")
	fs.Var(&opts.excludes, "exclude", "exclude glob pattern (repeatable)")
	fs.StringVar(&opts.excludeFrom, "exclude-from", "", "path to file containing exclude patterns")
	fs.StringVar(&opts.onChangeRaw, "on-change", opts.onChangeRaw, "changed-file policy: revision or skip")
	fs.StringVar(&opts.onConflictRaw, "on-conflict", opts.onConflictRaw, "conflict policy: skip or revision")
	fs.BoolVar(&opts.deleteItems, "delete", false, "move locally deleted remote items to Drive trash")
	fs.IntVar(&opts.maxDelete, "max-delete", opts.maxDelete, "abort delete pass if more than N items would be trashed")
	fs.IntVar(&opts.concurrencyFolders, "concurrency-folders", opts.concurrencyFolders, "folder worker concurrency")
	fs.IntVar(&opts.concurrencyFiles, "concurrency-files", opts.concurrencyFiles, "file worker concurrency")
	fs.IntVar(&opts.concurrencyBlocks, "concurrency-blocks", opts.concurrencyBlocks, "storage block concurrency")
	fs.Int64Var(&opts.maxBufferBytes, "max-buffer-bytes", opts.maxBufferBytes, "maximum in-flight byte budget")
	fs.Float64Var(&opts.verifySample, "verify-sample", 0, "percentage of uploaded files to download and verify (0-100)")
	fs.BoolVar(&opts.dryRun, "dry-run", false, "walk and compare without uploading or mutating store")
	fs.StringVar(&opts.skipReportPath, "skip-report", "", "path for JSONL skip and failure report")
	fs.BoolVar(&opts.bench, "bench", false, "print throughput and memory benchmark stats")
	fs.StringVar(&opts.apiURL, "api-url", "", "Proton API base URL override for testing")
}

// mergeProfileConfig fills unset CLI flags from the profile's optional JSON
// config file.
func mergeProfileConfig(
	prof profile.Profile,
	getenv func(string) string,
	opts *syncOptions,
	setFlags map[string]bool,
) error {

	cfg, found, err := prof.ReadConfig(getenv)
	if err != nil {
		return fmt.Errorf("load profile config: %w", err)
	}

	if !found {
		return nil
	}

	applyStringDefaults(&cfg, opts, setFlags)
	applyNumericDefaults(&cfg, opts, setFlags)

	return nil
}

// applyStringDefaults merges unset string and exclude fields from cfg.
func applyStringDefaults(cfg *profile.FileConfig, opts *syncOptions, setFlags map[string]bool) {

	setStringDefault(&opts.source, cfg.Source, setFlags, "source")
	setStringDefault(&opts.dest, cfg.Dest, setFlags, "dest")
	setStringDefault(&opts.excludeFrom, cfg.ExcludeFrom, setFlags, "exclude-from")
	setStringDefault(&opts.onChangeRaw, cfg.OnChange, setFlags, "on-change")
	setStringDefault(&opts.onConflictRaw, cfg.OnConflict, setFlags, "on-conflict")

	if len(cfg.Excludes) > 0 {
		opts.excludes = append(append(stringSliceFlag(nil), cfg.Excludes...), opts.excludes...)
	}
}

// setStringDefault assigns fallback to dst when flagName was not explicitly
// set and fallback is non-empty.
func setStringDefault(dst *string, fallback string, setFlags map[string]bool, flagName string) {

	if !setFlags[flagName] && fallback != "" {
		*dst = fallback
	}
}

// applyNumericDefaults merges unset concurrency, buffer, and delete fields
// from cfg.
func applyNumericDefaults(cfg *profile.FileConfig, opts *syncOptions, setFlags map[string]bool) {

	setIntDefault(&opts.concurrencyFolders, cfg.ConcurrencyFolders, setFlags, "concurrency-folders")
	setIntDefault(&opts.concurrencyFiles, cfg.ConcurrencyFiles, setFlags, "concurrency-files")
	setIntDefault(&opts.concurrencyBlocks, cfg.ConcurrencyBlocks, setFlags, "concurrency-blocks")
	setIntDefault(&opts.maxDelete, cfg.MaxDelete, setFlags, "max-delete")

	if !setFlags["max-buffer-bytes"] && cfg.MaxBufferBytes > 0 {
		opts.maxBufferBytes = cfg.MaxBufferBytes
	}

	if !setFlags["delete"] && cfg.Delete {
		opts.deleteItems = true
	}

	if !setFlags["verify-sample"] && cfg.VerifySample > 0 {
		opts.verifySample = cfg.VerifySample
	}
}

// setIntDefault assigns fallback to dst when flagName was not explicitly set
// and fallback is positive.
func setIntDefault(dst *int, fallback int, setFlags map[string]bool, flagName string) {

	if !setFlags[flagName] && fallback > 0 {
		*dst = fallback
	}
}

// validateSyncOptions verifies required flags, paths, policies, and bounds.
func validateSyncOptions(opts *syncOptions, stateDir string) error {

	if err := validateSyncSource(opts, stateDir); err != nil {
		return err
	}

	if err := validateSyncDest(opts); err != nil {
		return err
	}

	if err := validateSyncPolicies(opts); err != nil {
		return err
	}

	return validateSyncNumericBounds(opts)
}

// validateSyncNumericBounds checks concurrency, buffer, delete, and verify
// bounds on opts.
func validateSyncNumericBounds(opts *syncOptions) error {

	if opts.concurrencyFolders <= 0 || opts.concurrencyFiles <= 0 ||
		opts.concurrencyBlocks <= 0 || opts.maxBufferBytes <= 0 {
		return fmt.Errorf("%w: concurrency and --max-buffer-bytes must be positive", errInvalidSyncFlag)
	}

	if opts.maxDelete <= 0 {
		return fmt.Errorf("%w: --max-delete must be positive", errInvalidSyncFlag)
	}

	if opts.verifySample < 0 || opts.verifySample > percentScale {
		return fmt.Errorf("%w: --verify-sample must be between 0 and 100", errInvalidSyncFlag)
	}

	return nil
}

// stateDirRoot returns the neutron state root shared across profiles (the
// parent of absState when named "neutron"), or absState itself.
func stateDirRoot(absState string) string {

	parent := filepath.Dir(absState)
	if filepath.Base(parent) == "neutron" {
		return parent
	}

	return absState
}

// validateSyncSource ensures --source is an existing directory and does not
// sit inside neutron's state directory. When the state directory sits inside
// --source (for example --source ~ with ~/.local/state/neutron), it is
// excluded automatically rather than rejected.
func validateSyncSource(opts *syncOptions, stateDir string) error {

	if strings.TrimSpace(opts.source) == "" {
		return fmt.Errorf("%w: --source is required", errInvalidSyncFlag)
	}

	absSource, err := filepath.Abs(opts.source)
	if err != nil {
		return fmt.Errorf("%w: resolve --source: %w", errInvalidSyncFlag, err)
	}

	info, err := os.Stat(absSource)
	if err != nil || !info.IsDir() {
		return fmt.Errorf("%w: --source %q must be an existing directory", errInvalidSyncFlag, opts.source)
	}

	absState, err := filepath.Abs(stateDir)
	if err == nil {
		stateRoot := stateDirRoot(absState)
		if isSameOrInside(absSource, stateRoot) {
			return fmt.Errorf(
				"%w: --source %q must be outside state directory %q",
				errInvalidSyncFlag,
				absSource,
				stateRoot,
			)
		}
	}

	opts.source = absSource

	return nil
}

// validateSyncDest normalizes and checks --dest under /my-files.
func validateSyncDest(opts *syncOptions) error {

	if strings.TrimSpace(opts.dest) == "" {
		return fmt.Errorf("%w: --dest is required", errInvalidSyncFlag)
	}

	dest := path.Clean(opts.dest)
	if dest != myFilesRoot && !strings.HasPrefix(dest, myFilesRoot+"/") {
		return fmt.Errorf("%w: %q must start with %s", errInvalidDest, opts.dest, myFilesRoot)
	}

	opts.dest = dest

	return nil
}

// validateSyncPolicies parses --on-change and --on-conflict values.
func validateSyncPolicies(opts *syncOptions) error {

	switch opts.onChangeRaw {
	case policyRevision:
		opts.onChange = pipeline.ChangeRevision
	case policySkip:
		opts.onChange = pipeline.ChangeSkip
	default:
		return fmt.Errorf("%w: --on-change must be %q or %q", errInvalidSyncFlag, policyRevision, policySkip)
	}

	switch opts.onConflictRaw {
	case policySkip:
		opts.onConflict = pipeline.ConflictSkip
	case policyRevision:
		opts.onConflict = pipeline.ConflictRevision
	default:
		return fmt.Errorf("%w: --on-conflict must be %q or %q", errInvalidSyncFlag, policySkip, policyRevision)
	}

	return nil
}

// buildExcludeMatcher compiles reserved exclusions, an automatic state-dir
// exclusion when neutron's state sits inside --source, and user patterns.
func buildExcludeMatcher(opts *syncOptions, stateDir string) (*filter.Matcher, error) {

	patterns := []string{stateSnapshotDirName + "/"}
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

	matcher, err := filter.NewMatcher(patterns)
	if err != nil {
		return nil, fmt.Errorf("compile excludes: %w", err)
	}

	return matcher, nil
}

// stateDirExcludePattern returns an anchored directory exclude pattern when
// neutron's state root sits strictly inside sourceDir (for example
// "/.local/state/neutron/" when --source is ~), or "" otherwise.
func stateDirExcludePattern(sourceDir, stateDir string) string {

	absSource, err := filepath.Abs(sourceDir)
	if err != nil {
		return ""
	}

	absState, err := filepath.Abs(stateDir)
	if err != nil {
		return ""
	}

	stateRoot := stateDirRoot(absState)
	if !isSameOrInside(stateRoot, absSource) || stateRoot == absSource {
		return ""
	}

	rel, err := filepath.Rel(absSource, stateRoot)
	if err != nil || rel == "." {
		return ""
	}

	return "/" + escapeExcludePath(filepath.ToSlash(rel)) + "/"
}

// escapeExcludePath escapes [path.Match] metacharacters in a slash-separated
// relative path so a literal directory path is matched verbatim.
func escapeExcludePath(rel string) string {

	var b strings.Builder
	b.Grow(len(rel))
	for _, r := range rel {
		if strings.ContainsRune(`\*?[`, r) {
			b.WriteByte('\\')
		}

		b.WriteRune(r)
	}

	return b.String()
}

// executeSyncRun opens the session, Drive client, manifest store, optional
// skip report, and executes one pipeline pass.
func executeSyncRun(
	ctx context.Context,
	prof profile.Profile,
	opts *syncOptions,
	matcher *filter.Matcher,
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

	apiMax := max(opts.concurrencyFiles, pace.DefaultAPIMax)
	storageMax := max(opts.concurrencyBlocks, pace.DefaultStorageMax)
	gate := pace.NewGate(&pace.Config{
		API:     pace.DomainConfig{Initial: opts.concurrencyFiles, Max: apiMax},
		Storage: pace.DomainConfig{Initial: opts.concurrencyBlocks, Max: storageMax},
	})

	apiCfg := newAPIConfig(opts.apiURL, &http.Client{Timeout: syncHTTPTimeout})
	apiCfg.Gate = gate

	acct, err := account.NewClient(session, &account.ClientConfig{
		API: apiCfg,
		RefreshHook: func(ctx context.Context, rotated account.Session) error {
			defer account.ClearSession(&rotated)
			return prof.WriteSession(ctx, rotated)
		},
	})
	if err != nil {
		return fmt.Errorf("create account client: %w", err)
	}

	return runSyncWithAccount(ctx, prof, opts, matcher, acct, gate, clientUID, proc)
}

// runSyncWithAccount opens the manifest store and skip report, constructs
// the sync pipeline, executes it, uploads the state snapshot, and writes
// summary output.
func runSyncWithAccount(
	ctx context.Context,
	prof profile.Profile,
	opts *syncOptions,
	matcher *filter.Matcher,
	acct *account.Client,
	gate *pace.Gate,
	clientUID string,
	proc *process,
) error {

	clients, err := buildSyncClients(ctx, acct, clientUID, proc.diagnosticLogger())
	if err != nil {
		return err
	}

	st, err := store.Open(prof.StateDir)
	if err != nil {
		return fmt.Errorf("open manifest store: %w", err)
	}

	runErr := runSyncWithStore(ctx, opts, matcher, clients, st, gate, proc)
	closeErr := st.Close()
	if runErr != nil {
		return errors.Join(runErr, closeErr)
	}

	if closeErr != nil {
		return fmt.Errorf("close manifest store: %w", closeErr)
	}

	if !opts.dryRun {
		if snapErr := uploadStateSnapshot(ctx, prof, clients.nodes, clients.uploader); snapErr != nil {
			return fmt.Errorf("upload state snapshot: %w", snapErr)
		}
	}

	return nil
}

// buildSyncClients unlocks account keys and wires nodes, upload, download,
// and events clients for a sync run, each logging to logger.
func buildSyncClients(
	ctx context.Context,
	acct *account.Client,
	clientUID string,
	logger *slog.Logger,
) (*syncClients, error) {

	keyrings, err := acct.Unlock(ctx)
	if err != nil {
		return nil, fmt.Errorf("unlock account keys: %w", err)
	}

	nodesStore, err := nodes.New(&nodes.Config{API: acct.APIClient(), Keyrings: keyrings, Logger: logger})
	if err != nil {
		return nil, fmt.Errorf("create node store: %w", err)
	}

	uploader, err := upload.New(&upload.Config{
		API:       acct.APIClient(),
		Nodes:     nodesStore,
		ClientUID: clientUID,
		Tool:      toolVersion(),
		Logger:    logger,
	})
	if err != nil {
		return nil, fmt.Errorf("create upload client: %w", err)
	}

	evClient, err := events.New(&events.Config{
		API:    acct.APIClient(),
		Nodes:  nodesStore,
		Logger: logger,
	})
	if err != nil {
		return nil, fmt.Errorf("create events client: %w", err)
	}

	downloader, err := download.New(&download.Config{
		API:                    acct.APIClient(),
		Nodes:                  nodesStore,
		RequireCompressedXAttr: true,
		Logger:                 logger,
	})
	if err != nil {
		return nil, fmt.Errorf("create download client: %w", err)
	}

	return &syncClients{
		nodes:      nodesStore,
		uploader:   uploader,
		downloader: downloader,
		backend:    pipeline.NewDriveBackend(nodesStore, uploader, nil).WithEvents(evClient),
	}, nil
}

// runSyncWithStore runs one sync pass using an open manifest store and
// optional skip report writer.
func runSyncWithStore(
	ctx context.Context,
	opts *syncOptions,
	matcher *filter.Matcher,
	clients *syncClients,
	st *store.Store,
	gate *pace.Gate,
	proc *process,
) error {

	if err := warnKnownBadWriters(proc.stderr, st, proc.activeQuirks()); err != nil {
		return err
	}

	scanner, err := walk.New(opts.source, &walk.Config{Excludes: matcher})
	if err != nil {
		return fmt.Errorf("create directory scanner: %w", err)
	}

	skipWriter, err := openOptionalSkipWriter(opts.skipReportPath)
	if err != nil {
		return err
	}

	tracker := newOptionalUploadTracker(opts)

	runner, err := pipeline.New(&pipeline.Config{
		Source:         opts.source,
		Dest:           opts.dest,
		Scanner:        scanner,
		Store:          st,
		Backend:        clients.backend,
		FolderWorkers:  opts.concurrencyFolders,
		FileWorkers:    opts.concurrencyFiles,
		MaxBufferBytes: opts.maxBufferBytes,
		OnChange:       opts.onChange,
		OnConflict:     opts.onConflict,
		Delete:         opts.deleteItems,
		MaxDelete:      opts.maxDelete,
		DryRun:         opts.dryRun,
		Observer:       buildSyncObserver(skipWriter, tracker),
		Logger:         proc.diagnosticLogger(),
	})
	if err != nil {
		return errors.Join(fmt.Errorf("create sync pipeline: %w", err), skipWriter.Close())
	}

	start := time.Now()
	sum, runErr := runner.Run(ctx)
	if closeErr := skipWriter.Close(); runErr != nil || closeErr != nil {
		return errors.Join(runErr, closeErr)
	}

	if err := runPostSyncVerify(ctx, clients, tracker, opts.verifySample, proc.stderr); err != nil {
		return err
	}

	return finishSyncOutput(proc.stdout, &sum, opts, gate, time.Since(start))
}

// openOptionalSkipWriter opens a JSONL skip report writer when p is non-empty.
func openOptionalSkipWriter(p string) (*report.SkipWriter, error) {

	if strings.TrimSpace(p) == "" {
		return nil, nil //nolint:nilnil // nil writer disables skip report cleanly
	}

	sw, err := report.OpenSkipWriter(p)
	if err != nil {
		return nil, fmt.Errorf("open skip report: %w", err)
	}

	return sw, nil
}

// newOptionalUploadTracker returns a tracker when post-sync verification is
// enabled on a non-dry-run sync.
func newOptionalUploadTracker(opts *syncOptions) *uploadTracker {

	if opts.dryRun || opts.verifySample <= 0 {
		return nil
	}

	return &uploadTracker{}
}

// runPostSyncVerify runs --verify-sample checks when tracker is active.
func runPostSyncVerify(
	ctx context.Context,
	clients *syncClients,
	tracker *uploadTracker,
	percent float64,
	stderr io.Writer,
) error {

	if tracker == nil {
		return nil
	}

	_, err := verifyUploadedSample(ctx, clients.downloader, tracker.snapshot(), percent, stderr)

	return err
}

// finishSyncOutput prints the past-tense summary and returns
// errSyncItemsFailed when any folder or file failed permanently.
func finishSyncOutput(
	stdout io.Writer,
	sum *pipeline.Summary,
	opts *syncOptions,
	gate *pace.Gate,
	elapsed time.Duration,
) error {

	mode := report.SummarySync
	if opts.dryRun {
		mode = report.SummaryDryRun
	}

	var bench *report.BenchMetrics
	if opts.bench {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		bench = &report.BenchMetrics{
			Elapsed:       elapsed,
			RateLimits:    gate.Stats(api.DomainAPI).RateLimits + gate.Stats(api.DomainStorage).RateLimits,
			PeakHeapBytes: ms.HeapAlloc,
		}
	}

	if err := report.WriteSummary(stdout, sum, mode, bench); err != nil {
		return fmt.Errorf("write sync output: %w", err)
	}

	if sum.DirsFailed > 0 || sum.FilesFailed > 0 {
		return fmt.Errorf("%w: %d folders, %d files", errSyncItemsFailed, sum.DirsFailed, sum.FilesFailed)
	}

	return nil
}

// buildSyncObserver connects skip, permanent failure, and upload events to
// sw and tracker.
func buildSyncObserver(sw *report.SkipWriter, tracker *uploadTracker) *pipeline.Observer {

	if sw == nil && tracker == nil {
		return nil
	}

	obs := &pipeline.Observer{}
	if sw != nil {
		obs.OnSkip = func(entry walk.SkippedEntry) {
			sw.Record(report.SkipRecord{
				Event:  "skip",
				Path:   entry.RelPath,
				Reason: entry.Reason.String(),
				Detail: entry.Detail,
			})
		}
		obs.OnFailure = func(f pipeline.Failure) {
			sw.Record(report.SkipRecord{
				Event:  "failure",
				Path:   f.RelPath,
				Reason: "failed",
				Detail: f.Err.Error(),
			})
		}
	}

	if tracker != nil {
		obs.OnUploaded = tracker.record
	}

	return obs
}

// warnKnownBadWriters counts synced files in st matching quirks and prints
// a past-tense warning to stderr for each affected known-bad writer.
func warnKnownBadWriters(stderr io.Writer, st *store.Store, quirks []cryptomodel.Quirk) error {

	if len(quirks) == 0 {
		return nil
	}

	counts, err := countFilesByWriter(st)
	if err != nil {
		return err
	}

	for _, w := range st.Writers() {
		if w.External || counts[w.ID] == 0 {
			continue
		}

		if err := warnWriterQuirks(stderr, w, counts[w.ID], quirks); err != nil {
			return err
		}
	}

	return nil
}

// warnWriterQuirks prints one warning line per quirk affecting w.
func warnWriterQuirks(stderr io.Writer, w store.WriterInfo, fileCount int, quirks []cryptomodel.Quirk) error {

	id := writerIdentityOf(w)
	for _, q := range quirks {
		if !q.Matches(id) {
			continue
		}

		_, err := fmt.Fprintf(
			stderr,
			"found %d files written by format %d, affected by bug %s; run neutron repair --bug %s\n",
			fileCount,
			w.Format,
			q.BugID,
			q.BugID,
		)
		if err != nil {
			return fmt.Errorf("write known-bad writer warning: %w", err)
		}
	}

	return nil
}

// countFilesByWriter counts synced file records in st keyed by WriterID.
func countFilesByWriter(st *store.Store) (map[uint32]int, error) {

	counts := make(map[uint32]int)
	for entry, err := range st.All() {
		if err != nil {
			return nil, fmt.Errorf("scan manifest for known-bad writers: %w", err)
		}

		if entry.Record.Kind == store.KindFile && entry.Record.Status == store.StatusSynced {
			counts[entry.Record.WriterID]++
		}
	}

	return counts, nil
}

// isSameOrInside reports whether candidate equals root or is nested inside
// root.
func isSameOrInside(candidate, root string) bool {

	rel, err := filepath.Rel(root, candidate)
	if err != nil {
		return false
	}

	parentPrefix := parentDirSegment + string(filepath.Separator)

	return rel == "." || (rel != parentDirSegment && !strings.HasPrefix(rel, parentPrefix))
}
