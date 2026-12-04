package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/pace"
	"github.com/jonreyna/neutron/internal/profile"
	"github.com/jonreyna/neutron/internal/store"
)

// errInvalidRepairFlag reports missing or conflicting flags on repair.
var errInvalidRepairFlag = errors.New("invalid repair flag")

// errUnknownBug reports a --bug ID not present in the quirks registry.
var errUnknownBug = errors.New("unknown bug id")

// errRepairIncomplete reports unrecoverable or failed records during repair.
var errRepairIncomplete = errors.New("repair incomplete")

// runRepair parses flags, takes the exclusive profile lock, finds affected
// records by --bug or --writer, and lists (dry run) or rewrites them.
func runRepair(ctx context.Context, args []string, proc *process) error {

	opts, err := parseRepairFlags(args, proc.stderr)
	if err != nil {
		return err
	}

	prof, err := newProfile(opts.profile, proc)
	if err != nil {
		return errorUsage(err)
	}

	if opts.source == "" {
		if cfg, found, cfgErr := prof.ReadConfig(proc.getenv); cfgErr == nil && found {
			opts.source = cfg.Source
		}
	}

	lock, err := prof.Lock()
	if err != nil {
		return fmt.Errorf("acquire profile lock: %w", err)
	}

	runErr := executeRepair(ctx, prof, &opts, proc)
	relErr := lock.Release()
	if runErr != nil {
		return errors.Join(runErr, relErr)
	}

	if relErr != nil {
		return fmt.Errorf("release profile lock: %w", relErr)
	}

	return nil
}

// parseRepairFlags parses and validates flags for "neutron repair".
func parseRepairFlags(args []string, stderr io.Writer) (repairOptions, error) {

	opts := repairOptions{profile: profile.DefaultName}
	var writerRaw string

	fs := flag.NewFlagSet("repair", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&opts.profile, "profile", opts.profile, "profile name")
	fs.StringVar(&opts.bugID, "bug", "", "known-bad quirk bug ID to repair")
	fs.StringVar(&writerRaw, "writer", "", "numeric manifest writer ID to repair")
	fs.BoolVar(&opts.dryRun, "dry-run", false, "list affected files without modifying Drive or store")
	fs.StringVar(&opts.source, "source", "", "local source directory for local-first reads")
	fs.StringVar(&opts.apiURL, "api-url", "", "Proton API base URL override for testing")

	if err := fs.Parse(args); err != nil {
		return repairOptions{}, errorUsage(fmt.Errorf("parse repair flags: %w", err))
	}

	if fs.NArg() > 0 {
		return repairOptions{}, errorUsage(fmt.Errorf("repair: %w %q", errUnexpectedArgument, fs.Arg(0)))
	}

	if err := parseOptionalWriterID(writerRaw, &opts.writerFilter, &opts.hasWriterFilter); err != nil {
		return repairOptions{}, errorUsage(err)
	}

	opts.bugID = strings.TrimSpace(opts.bugID)
	if (opts.bugID == "") == !opts.hasWriterFilter {
		return repairOptions{}, errorUsage(fmt.Errorf(
			"%w: specify exactly one of --bug or --writer",
			errInvalidRepairFlag,
		))
	}

	return opts, nil
}

// executeRepair opens the store, collects affected targets, and either prints
// them (--dry-run) or rewrites them on Drive.
func executeRepair(ctx context.Context, prof profile.Profile, opts *repairOptions, proc *process) error {

	st, err := store.Open(prof.StateDir)
	if err != nil {
		return fmt.Errorf("open manifest store: %w", err)
	}

	targets, collectErr := collectRepairTargets(st, opts, proc.activeQuirks())
	if collectErr != nil {
		return errors.Join(collectErr, st.Close())
	}

	if opts.dryRun {
		closeErr := st.Close()
		if writeErr := writeRepairDryRun(proc.stdout, targets); writeErr != nil {
			return errors.Join(writeErr, closeErr)
		}

		if closeErr != nil {
			return fmt.Errorf("close manifest store: %w", closeErr)
		}

		return nil
	}

	runErr := runLiveRepair(ctx, prof, opts, st, targets, proc)
	flushErr := st.Flush()
	closeErr := st.Close()

	return errors.Join(runErr, flushErr, closeErr)
}

// runLiveRepair unlocks Drive clients, rewrites targets, and prints summary.
func runLiveRepair(
	ctx context.Context,
	prof profile.Profile,
	opts *repairOptions,
	st *store.Store,
	targets []repairTarget,
	proc *process,
) error {

	clients, err := openRepairClients(ctx, prof, opts.apiURL, proc)
	if err != nil {
		return err
	}

	rp := &repairer{
		nodes:      clients.nodes,
		uploader:   clients.uploader,
		downloader: clients.downloader,
		store:      st,
		sourceDir:  opts.source,
		stderr:     proc.stderr,
	}
	rp.repairAll(ctx, targets)

	_, err = fmt.Fprintf(
		proc.stdout,
		"repaired %d files (%d local, %d via quirk), unrecoverable %d, failed %d\n",
		rp.summary.repairedLocal+rp.summary.repairedQuirk,
		rp.summary.repairedLocal,
		rp.summary.repairedQuirk,
		rp.summary.unrecoverable,
		rp.summary.failed,
	)
	if err != nil {
		return fmt.Errorf("write repair summary: %w", err)
	}

	if rp.summary.unrecoverable > 0 || rp.summary.failed > 0 {
		return fmt.Errorf(
			"%w: %d unrecoverable, %d failed",
			errRepairIncomplete,
			rp.summary.unrecoverable,
			rp.summary.failed,
		)
	}

	return nil
}

// openRepairClients unlocks prof's session and constructs nodes, upload, and
// download clients for repair, using proc's transport and diagnostic
// logger.
func openRepairClients(
	ctx context.Context,
	prof profile.Profile,
	apiURL string,
	proc *process,
) (*syncClients, error) {

	clientUID, err := prof.ClientUID()
	if err != nil {
		return nil, fmt.Errorf("load client UID: %w", err)
	}

	acct, err := openProfileAccount(ctx, prof, apiURL, proc.transport)
	if err != nil {
		return nil, err
	}

	return buildSyncClients(ctx, acct, clientUID, proc.diagnosticLogger())
}

// openProfileAccount reads prof's session and constructs an account.Client
// wired with prof's atomic session refresh hook.
func openProfileAccount(
	ctx context.Context,
	prof profile.Profile,
	apiURL string,
	transport http.RoundTripper,
) (*account.Client, error) {

	sess, err := prof.ReadSession(ctx)
	if err != nil {
		return nil, fmt.Errorf("read profile session: %w", err)
	}

	defer account.ClearSession(&sess)

	apiCfg := newAPIConfig(apiURL, &http.Client{Transport: transport, Timeout: syncHTTPTimeout})
	apiCfg.Gate = pace.NewGate(nil)

	acct, err := account.NewClient(sess, &account.ClientConfig{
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

// collectRepairTargets selects all synced file entries matching opts.bugID
// or opts.writerFilter.
func collectRepairTargets(
	st *store.Store,
	opts *repairOptions,
	quirks []cryptomodel.Quirk,
) ([]repairTarget, error) {

	writerQuirk, err := resolveWriterQuirks(st.Writers(), opts, quirks)
	if err != nil {
		return nil, err
	}

	var targets []repairTarget
	for entry, scanErr := range st.All() {
		if scanErr != nil {
			return nil, fmt.Errorf("scan manifest: %w", scanErr)
		}

		if target, ok := buildRepairTarget(&entry, writerQuirk); ok {
			targets = append(targets, target)
		}
	}

	return targets, nil
}

// buildRepairTarget converts entry into a repairTarget if it is a synced
// remote file whose writer is in writerQuirk.
func buildRepairTarget(entry *store.Entry, writerQuirk map[uint32]cryptomodel.Quirk) (repairTarget, bool) {

	if !isSyncedRemoteFile(&entry.Record) {
		return repairTarget{}, false
	}

	q, ok := writerQuirk[entry.Record.WriterID]
	if !ok {
		return repairTarget{}, false
	}

	rel := entry.Name
	if entry.Dir != "" {
		rel = path.Join(entry.Dir, entry.Name)
	}

	mode := q.RepairMode
	if mode == "" {
		mode = cryptomodel.RepairModeRevision
	}

	return repairTarget{
		entry:       *entry,
		relPath:     rel,
		readerQuirk: q.ReaderQuirk,
		repairMode:  mode,
	}, true
}

// resolveWriterQuirks maps each affected numeric WriterID to its matching
// Quirk entry.
func resolveWriterQuirks(
	writers []store.WriterInfo,
	opts *repairOptions,
	quirks []cryptomodel.Quirk,
) (map[uint32]cryptomodel.Quirk, error) {

	if opts.bugID != "" {
		return resolveQuirksByBug(writers, opts.bugID, quirks)
	}

	return resolveQuirksByWriter(writers, opts.writerFilter, quirks), nil
}

// resolveQuirksByBug matches all non-external writers affected by bugID.
func resolveQuirksByBug(
	writers []store.WriterInfo,
	bugID string,
	quirks []cryptomodel.Quirk,
) (map[uint32]cryptomodel.Quirk, error) {

	bug, found := findQuirkByBugID(quirks, bugID)
	if !found {
		return nil, fmt.Errorf("%w: %q", errUnknownBug, bugID)
	}

	matched := make(map[uint32]cryptomodel.Quirk)
	for _, w := range writers {
		if !w.External && bug.Matches(writerIdentityOf(w)) {
			matched[w.ID] = bug
		}
	}

	return matched, nil
}

// resolveQuirksByWriter matches one numeric writer ID and pairs it with any
// matching Quirk from quirks.
func resolveQuirksByWriter(
	writers []store.WriterInfo,
	writerID uint32,
	quirks []cryptomodel.Quirk,
) map[uint32]cryptomodel.Quirk {

	matched := make(map[uint32]cryptomodel.Quirk)
	for _, w := range writers {
		if w.ID != writerID {
			continue
		}

		matched[w.ID] = firstMatchingQuirk(w, quirks)
	}

	return matched
}

// firstMatchingQuirk returns the first quirk matching w, or a default
// revision-mode quirk if none match.
func firstMatchingQuirk(w store.WriterInfo, quirks []cryptomodel.Quirk) cryptomodel.Quirk {

	id := writerIdentityOf(w)
	for _, candidate := range quirks {
		if candidate.Matches(id) {
			return candidate
		}
	}

	return cryptomodel.Quirk{RepairMode: cryptomodel.RepairModeRevision}
}

// findQuirkByBugID locates a quirk entry matching bugID.
func findQuirkByBugID(quirks []cryptomodel.Quirk, bugID string) (cryptomodel.Quirk, bool) {

	for _, q := range quirks {
		if q.BugID == bugID {
			return q, true
		}
	}

	return cryptomodel.Quirk{}, false
}

// writerIdentityOf converts a store.WriterInfo into a cryptomodel identity.
func writerIdentityOf(w store.WriterInfo) cryptomodel.WriterIdentity {

	return cryptomodel.WriterIdentity{
		Tool:   w.Tool,
		Model:  w.Model,
		Format: w.Format,
	}
}

// writeRepairDryRun prints every affected target without mutating anything.
func writeRepairDryRun(w io.Writer, targets []repairTarget) error {

	for i := range targets {
		t := &targets[i]
		_, err := fmt.Fprintf(
			w,
			"would repair %s (node %s, writer %d, mode %s)\n",
			t.relPath,
			t.entry.Record.NodeID,
			t.entry.Record.WriterID,
			t.repairMode,
		)
		if err != nil {
			return fmt.Errorf("write repair dry-run entry: %w", err)
		}
	}

	if _, err := fmt.Fprintf(w, "listed %d affected files for repair (dry run)\n", len(targets)); err != nil {
		return fmt.Errorf("write repair dry-run summary: %w", err)
	}

	return nil
}
