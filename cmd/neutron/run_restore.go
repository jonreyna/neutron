package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/download"
	"github.com/jonreyna/neutron/internal/drive/nodes"
	"github.com/jonreyna/neutron/internal/pace"
	"github.com/jonreyna/neutron/internal/pipeline"
	"github.com/jonreyna/neutron/internal/profile"
)

// defaultRestoreFileWorkers is how many files restore downloads at once
// unless --concurrency-files says otherwise.
const defaultRestoreFileWorkers = 12

// errInvalidRestoreFlag reports a missing or invalid flag on "neutron restore".
var errInvalidRestoreFlag = errors.New("invalid restore flag")

// runRestore parses flags, unlocks the profile's Drive session, resolves
// --from, and downloads the verified tree into --to.
func runRestore(ctx context.Context, args []string, proc *process) error {

	opts, err := parseRestoreFlags(args, proc.stderr)
	if err != nil {
		return err
	}

	prof, err := newProfile(opts.profile, proc)
	if err != nil {
		return errorUsage(err)
	}

	return executeRestore(ctx, prof, &opts, proc)
}

// parseRestoreFlags parses and validates flags for "neutron restore".
func parseRestoreFlags(args []string, stderr io.Writer) (restoreOptions, error) {

	opts := restoreOptions{
		profile:            profile.DefaultName,
		concurrencyFolders: pipeline.DefaultFolderWorkers,
		concurrencyFiles:   defaultRestoreFileWorkers,
	}

	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&opts.profile, "profile", opts.profile, "profile name")
	fs.StringVar(&opts.from, "from", "", "remote Proton Drive path under /my-files")
	fs.StringVar(&opts.to, "to", "", "local destination directory")
	fs.BoolVar(&opts.overwrite, "overwrite", false, "overwrite existing local files whose content differs")
	fs.BoolVar(&opts.state, "state", false, "restore the profile manifest state snapshot from Drive")
	fs.IntVar(&opts.concurrencyFolders, "concurrency-folders", opts.concurrencyFolders, "folders listed at once")
	fs.IntVar(&opts.concurrencyFiles, "concurrency-files", opts.concurrencyFiles, "files downloaded at once")
	fs.StringVar(&opts.apiURL, "api-url", "", "Proton API base URL override for testing")

	if err := fs.Parse(args); err != nil {
		return restoreOptions{}, errorUsage(fmt.Errorf("parse restore flags: %w", err))
	}

	if fs.NArg() > 0 {
		return restoreOptions{}, errorUsage(fmt.Errorf("restore: %w %q", errUnexpectedArgument, fs.Arg(0)))
	}

	if opts.concurrencyFolders <= 0 || opts.concurrencyFiles <= 0 {
		return restoreOptions{}, errorUsage(fmt.Errorf("%w: concurrency must be positive", errInvalidRestoreFlag))
	}

	if err := validateRestoreOptions(&opts); err != nil {
		return restoreOptions{}, errorUsage(err)
	}

	return opts, nil
}

// validateRestoreOptions checks --from and --to paths or --state exclusivity.
func validateRestoreOptions(opts *restoreOptions) error {

	if opts.state {
		if strings.TrimSpace(opts.from) != "" || strings.TrimSpace(opts.to) != "" {
			return fmt.Errorf("%w: --state cannot be combined with --from or --to", errInvalidRestoreFlag)
		}

		return nil
	}

	cleanedFrom := path.Clean(strings.TrimSpace(opts.from))
	if cleanedFrom != "/my-files" && !strings.HasPrefix(cleanedFrom, "/my-files/") {
		return fmt.Errorf("%w: --from must start with /my-files", errInvalidRestoreFlag)
	}

	opts.from = cleanedFrom

	if strings.TrimSpace(opts.to) == "" {
		return fmt.Errorf("%w: --to is required", errInvalidRestoreFlag)
	}

	absTo, err := filepath.Abs(opts.to)
	if err != nil {
		return fmt.Errorf("%w: resolve --to: %w", errInvalidRestoreFlag, err)
	}

	if info, statErr := os.Stat(absTo); statErr == nil && !info.IsDir() {
		return fmt.Errorf("%w: --to %q exists and is not a directory", errInvalidRestoreFlag, opts.to)
	}

	opts.to = absTo

	return nil
}

// executeRestore opens the Drive clients and runs either state snapshot
// restoration or recursive file restoration.
func executeRestore(ctx context.Context, prof profile.Profile, opts *restoreOptions, proc *process) error {

	if opts.state {
		return executeRestoreState(ctx, prof, opts, proc)
	}

	nodesStore, downloader, err := openRestoreClients(
		ctx,
		prof,
		opts.apiURL,
		opts.concurrencyFiles,
		proc.transport,
	)
	if err != nil {
		return err
	}

	rootNode, err := nodesStore.Resolve(ctx, opts.from, nodes.ResolveExisting)
	if err != nil {
		return fmt.Errorf("resolve remote path %q: %w", opts.from, err)
	}

	r := &restorer{
		nodes:         nodesStore,
		downloader:    downloader,
		overwrite:     opts.overwrite,
		folderWorkers: opts.concurrencyFolders,
		fileWorkers:   opts.concurrencyFiles,
	}

	if err := r.restoreNode(ctx, &rootNode, opts.to); err != nil {
		return err
	}

	return writeRestoreSummary(proc.stdout, &r.summary)
}

// executeRestoreState acquires the profile lock, restores the remote state
// snapshot into prof.StateDir, and verifies the resulting store.
func executeRestoreState(
	ctx context.Context,
	prof profile.Profile,
	opts *restoreOptions,
	proc *process,
) error {

	lock, err := prof.Lock()
	if err != nil {
		return fmt.Errorf("acquire profile lock: %w", err)
	}

	nodesStore, downloader, openErr := openRestoreClients(
		ctx,
		prof,
		opts.apiURL,
		opts.concurrencyFiles,
		proc.transport,
	)
	if openErr != nil {
		return errors.Join(openErr, lock.Release())
	}

	runErr := restoreStateSnapshot(ctx, prof, nodesStore, downloader)
	relErr := lock.Release()
	if runErr != nil {
		return errors.Join(runErr, relErr)
	}

	if relErr != nil {
		return fmt.Errorf("release profile lock: %w", relErr)
	}

	if _, err := fmt.Fprintf(proc.stdout, "restored state snapshot for profile %s\n", prof.Name); err != nil {
		return fmt.Errorf("write restore state output: %w", err)
	}

	return nil
}

// openRestoreClients unlocks the profile session and constructs nodes.Store
// and download.Client with a pace gate sized for fileWorkers.
func openRestoreClients(
	ctx context.Context,
	prof profile.Profile,
	apiURL string,
	fileWorkers int,
	transport http.RoundTripper,
) (*nodes.Store, *download.Client, error) {

	sess, err := prof.ReadSession(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("read profile session: %w", err)
	}

	defer account.ClearSession(&sess)

	apiMax := max(fileWorkers, pace.DefaultAPIMax)
	storageInitial := max(fileWorkers, pace.DefaultStorageInitial)
	storageMax := max(storageInitial, pace.DefaultStorageMax)
	gate := pace.NewGate(&pace.Config{
		API:     pace.DomainConfig{Initial: fileWorkers, Max: apiMax},
		Storage: pace.DomainConfig{Initial: storageInitial, Max: storageMax},
	})
	httpClient := &http.Client{
		Transport: transport,
		Timeout:   syncHTTPTimeout,
	}

	apiCfg := newAPIConfig(apiURL, httpClient)
	apiCfg.Gate = gate

	acct, err := account.NewClient(sess, &account.ClientConfig{
		API: apiCfg,
		RefreshHook: func(ctx context.Context, rotated account.Session) error {
			defer account.ClearSession(&rotated)
			return prof.WriteSession(ctx, rotated)
		},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("create account client: %w", err)
	}

	keyrings, err := acct.Unlock(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("unlock account keys: %w", err)
	}

	nodesStore, err := nodes.New(&nodes.Config{API: acct.APIClient(), Keyrings: keyrings})
	if err != nil {
		return nil, nil, fmt.Errorf("create node store: %w", err)
	}

	downloader, err := download.New(&download.Config{
		API:   acct.APIClient(),
		Nodes: nodesStore,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("create download client: %w", err)
	}

	return nodesStore, downloader, nil
}

// writeRestoreSummary prints the past-tense restore summary to w.
func writeRestoreSummary(w io.Writer, sum *restoreSummary) error {

	_, err := fmt.Fprintf(
		w,
		"completed restore: created %d folders, restored %d files, skipped %d complete, %d bytes\n",
		sum.dirsCreated.Load(),
		sum.filesRestored.Load(),
		sum.filesSkipped.Load(),
		sum.bytesRestored.Load(),
	)
	if err != nil {
		return fmt.Errorf("write restore summary: %w", err)
	}

	return nil
}
