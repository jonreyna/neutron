package main

import (
	"context"
	"crypto/sha1" //nolint:gosec // G505: Proton Drive XAttr uses SHA-1 content digests
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"path"
	"strconv"
	"strings"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/download"
	"github.com/jonreyna/neutron/internal/drive/nodes"
	"github.com/jonreyna/neutron/internal/pace"
	"github.com/jonreyna/neutron/internal/profile"
	"github.com/jonreyna/neutron/internal/store"
)

// uploadedFileRef records one file uploaded or revised during a sync run for
// --verify-sample post-upload verification.
type uploadedFileRef struct {
	// relPath is the slash-separated path relative to --source.
	relPath string
	// nodeID is the remote Proton Drive link ID.
	nodeID string
	// sha1Hex is the expected lowercase hex plaintext SHA-1 digest.
	sha1Hex string
}

const (
	// defaultVerifySample is the default number of files checked by verify.
	defaultVerifySample = 20
	// percentScale divides percentages in [0, 100].
	percentScale = 100.0
	// decimalBase parses base-10 numeric IDs.
	decimalBase = 10
	// uint32Bits is the bit width for writer IDs.
	uint32Bits = 32
)

// errInvalidVerifyFlag reports invalid or conflicting flags on verify.
var errInvalidVerifyFlag = errors.New("invalid verify flag")

// errVerifyFailed reports one or more files that failed download, decryption,
// or SHA-1 verification.
var errVerifyFailed = errors.New("verification failed")

// runVerify parses flags, opens the profile's manifest store and Drive
// download client, re-downloads selected files, and checks SHA-1 integrity.
func runVerify(ctx context.Context, args []string, proc *process) error {

	opts, err := parseVerifyFlags(args, proc.stderr)
	if err != nil {
		return err
	}

	prof, err := newProfile(opts.profile, proc)
	if err != nil {
		return errorUsage(err)
	}

	return executeVerify(ctx, prof, &opts, proc)
}

// parseVerifyFlags parses and validates flags for "neutron verify".
func parseVerifyFlags(args []string, stderr io.Writer) (verifyOptions, error) {

	opts := verifyOptions{
		profile: profile.DefaultName,
		sample:  defaultVerifySample,
	}

	var writerRaw string
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&opts.profile, "profile", opts.profile, "profile name")
	fs.IntVar(&opts.sample, "sample", opts.sample, "number of synced files to verify")
	fs.BoolVar(&opts.all, "all", false, "verify every matching synced file")
	fs.StringVar(&writerRaw, "writer", "", "filter by numeric writer ID from manifest writers")
	fs.StringVar(&opts.apiURL, "api-url", "", "Proton API base URL override for testing")

	if err := fs.Parse(args); err != nil {
		return verifyOptions{}, errorUsage(fmt.Errorf("parse verify flags: %w", err))
	}

	if fs.NArg() > 0 {
		return verifyOptions{}, errorUsage(fmt.Errorf("verify: %w %q", errUnexpectedArgument, fs.Arg(0)))
	}

	if !opts.all && opts.sample <= 0 {
		return verifyOptions{}, errorUsage(fmt.Errorf("%w: --sample must be positive", errInvalidVerifyFlag))
	}

	if err := parseOptionalWriterID(writerRaw, &opts.writerFilter, &opts.hasWriterFilter); err != nil {
		return verifyOptions{}, errorUsage(err)
	}

	return opts, nil
}

// parseOptionalWriterID parses an optional unsigned 32-bit writer ID string.
func parseOptionalWriterID(raw string, dst *uint32, has *bool) error {

	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}

	parsed, err := strconv.ParseUint(trimmed, decimalBase, uint32Bits)
	if err != nil || parsed == 0 {
		return fmt.Errorf("%w: invalid --writer %q", errInvalidVerifyFlag, raw)
	}

	*dst = uint32(parsed)
	*has = true

	return nil
}

// executeVerify loads matching synced records and verifies each selected
// remote file's decryption and SHA-1 digest.
func executeVerify(ctx context.Context, prof profile.Profile, opts *verifyOptions, proc *process) error {

	downloader, err := openStrictDownloader(ctx, prof, opts.apiURL, proc.transport)
	if err != nil {
		return err
	}

	st, err := store.Open(prof.StateDir)
	if err != nil {
		return fmt.Errorf("open manifest store: %w", err)
	}

	entries, collectErr := collectVerifyEntries(st, opts)
	closeErr := st.Close()
	if collectErr != nil {
		return errors.Join(collectErr, closeErr)
	}

	if closeErr != nil {
		return fmt.Errorf("close manifest store: %w", closeErr)
	}

	counts := runVerifyEntries(ctx, downloader, entries, proc.stderr)
	_, err = fmt.Fprintf(proc.stdout, "verified %d files, failed %d\n", counts.verified, counts.failed)
	if err != nil {
		return fmt.Errorf("write verify output: %w", err)
	}

	if counts.failed > 0 {
		return fmt.Errorf("%w: %d of %d files failed", errVerifyFailed, counts.failed, len(entries))
	}

	return nil
}

// openStrictDownloader unlocks prof's session and constructs a download
// client that enforces compressed XAttr by default.
func openStrictDownloader(
	ctx context.Context,
	prof profile.Profile,
	apiURL string,
	transport http.RoundTripper,
) (*download.Client, error) {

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

	keyrings, err := acct.Unlock(ctx)
	if err != nil {
		return nil, fmt.Errorf("unlock account keys: %w", err)
	}

	nodesStore, err := nodes.New(&nodes.Config{API: acct.APIClient(), Keyrings: keyrings})
	if err != nil {
		return nil, fmt.Errorf("create node store: %w", err)
	}

	dl, err := download.New(&download.Config{
		API:                    acct.APIClient(),
		Nodes:                  nodesStore,
		RequireCompressedXAttr: true,
	})
	if err != nil {
		return nil, fmt.Errorf("create download client: %w", err)
	}

	return dl, nil
}

// collectVerifyEntries gathers synced file records matching opts and applies
// deterministic stride sampling unless opts.all is true.
func collectVerifyEntries(st *store.Store, opts *verifyOptions) ([]store.Entry, error) {

	var all []store.Entry
	for entry, err := range st.All() {
		if err != nil {
			return nil, fmt.Errorf("scan manifest: %w", err)
		}

		if !isSyncedRemoteFile(&entry.Record) {
			continue
		}

		if opts.hasWriterFilter && entry.Record.WriterID != opts.writerFilter {
			continue
		}

		all = append(all, entry)
	}

	if opts.all || len(all) <= opts.sample {
		return all, nil
	}

	return strideSampleEntries(all, opts.sample), nil
}

// strideSampleEntries picks n evenly spaced entries from all.
func strideSampleEntries(all []store.Entry, n int) []store.Entry {

	out := make([]store.Entry, 0, n)
	for i := range n {
		idx := i * len(all) / n
		out = append(out, all[idx])
	}

	return out
}

// isSyncedRemoteFile reports whether rec is a synced file with a remote NodeID.
func isSyncedRemoteFile(rec *store.Record) bool {
	return rec.Kind == store.KindFile && rec.Status == store.StatusSynced && rec.NodeID != ""
}

// runVerifyEntries downloads, decrypts, and checks SHA-1 for each entry.
func runVerifyEntries(
	ctx context.Context,
	dl *download.Client,
	entries []store.Entry,
	stderr io.Writer,
) verifySummary {

	var out verifySummary
	for i := range entries {
		e := &entries[i]
		rel := e.Name
		if e.Dir != "" {
			rel = path.Join(e.Dir, e.Name)
		}

		wantSHA1 := ""
		if e.Record.HasSHA1 {
			wantSHA1 = hex.EncodeToString(e.Record.SHA1[:])
		}

		if err := verifyRemoteFileSHA1(ctx, dl, e.Record.NodeID, wantSHA1); err != nil {
			out.failed++
			writeDiagBestEffortf(stderr, "failed verification for %s (%s): %v\n", rel, e.Record.NodeID, err)

			continue
		}

		out.verified++
	}

	return out
}

// writeDiagBestEffortf writes a diagnostic line to stderr, ignoring write
// failures on non-fatal warning paths.
func writeDiagBestEffortf(w io.Writer, format string, args ...any) {
	//nolint:errcheck // best-effort diagnostic line on stderr
	fmt.Fprintf(w, format, args...)
}

// verifyUploadedSample verifies a percentage of files uploaded during a sync
// run (implementing sync --verify-sample PERCENT).
func verifyUploadedSample(
	ctx context.Context,
	dl *download.Client,
	uploaded []uploadedFileRef,
	percent float64,
	stderr io.Writer,
) (int, error) {

	if percent <= 0 || len(uploaded) == 0 {
		return 0, nil
	}

	count := int(math.Ceil(float64(len(uploaded)) * percent / percentScale))
	count = min(max(count, 1), len(uploaded))

	var verified, failed int
	for i := range count {
		idx := i * len(uploaded) / count
		ref := uploaded[idx]
		if err := verifyRemoteFileSHA1(ctx, dl, ref.nodeID, ref.sha1Hex); err != nil {
			failed++
			writeDiagBestEffortf(stderr, "failed post-upload verification for %s: %v\n", ref.relPath, err)

			continue
		}

		verified++
	}

	if failed > 0 {
		return verified, fmt.Errorf("%w: %d of %d sampled uploads failed", errVerifyFailed, failed, count)
	}

	return verified, nil
}

// verifyRemoteFileSHA1 opens nodeID, streams every byte through SHA-1, and
// checks it against wantSHA1 (when non-empty).
func verifyRemoteFileSHA1(ctx context.Context, dl *download.Client, nodeID, wantSHA1 string) error {

	reader, err := dl.Open(ctx, nodeID, 0, -1)
	if err != nil {
		return fmt.Errorf("open %s: %w", nodeID, err)
	}

	//nolint:gosec // G401: Proton Drive XAttr uses SHA-1 content digests
	h := sha1.New()
	_, copyErr := io.Copy(h, reader)
	closeErr := reader.Close()
	if copyErr != nil {
		return errors.Join(fmt.Errorf("read %s: %w", nodeID, copyErr), closeErr)
	}

	if closeErr != nil {
		return fmt.Errorf("close %s: %w", nodeID, closeErr)
	}

	if err := reader.ManifestVerifyErr(); err != nil {
		return fmt.Errorf("manifest signature for %s: %w", nodeID, err)
	}

	got := hex.EncodeToString(h.Sum(nil))
	if wantSHA1 != "" && got != wantSHA1 {
		return fmt.Errorf("%w: got sha1 %s, want %s", errVerifyFailed, got, wantSHA1)
	}

	return nil
}
