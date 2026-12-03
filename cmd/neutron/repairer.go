package main

import (
	"context"
	"crypto/sha1" //nolint:gosec // G505: Proton Drive XAttr uses SHA-1 content digests
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"time"

	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/drive/download"
	"github.com/jonreyna/neutron/internal/drive/nodes"
	"github.com/jonreyna/neutron/internal/drive/upload"
	"github.com/jonreyna/neutron/internal/store"
)

// repairer rewrites files produced by known-bad writers using either local
// plaintext (when SHA-1 matches) or quirk-enabled remote downloads, in
// revision or replace mode.
type repairer struct {
	// nodes resolves parent folders and trashes replaced nodes.
	nodes *nodes.Store
	// uploader writes repaired revisions or fresh replacement files.
	uploader *upload.Client
	// downloader reads remote copies through backwards-compatibility quirks.
	downloader *download.Client
	// store is the open profile manifest store.
	store *store.Store
	// sourceDir is the optional local sync root for local-first reads.
	sourceDir string
	// stderr receives per-file unrecoverable or failure diagnostics.
	stderr io.Writer
	// summary accumulates repair outcome counters.
	summary repairSummary
}

// repairSource selects where verified plaintext came from for a repair.
type repairSource int

const (
	// repairSourceNone indicates neither local nor remote plaintext matched.
	repairSourceNone repairSource = iota
	// repairSourceLocal indicates plaintext came from a matching local file.
	repairSourceLocal
	// repairSourceQuirk indicates plaintext came from a quirk-enabled download.
	repairSourceQuirk
)

// repairAll rewrites every target in targets, updating the manifest store
// with the new writer identity and (in replace mode) the new node ID.
func (rp *repairer) repairAll(ctx context.Context, targets []repairTarget) {

	for i := range targets {
		if ctx.Err() != nil {
			return
		}

		rp.repairOne(ctx, &targets[i])
	}
}

// repairOne obtains verified plaintext for target and rewrites it via
// revision or replace mode.
func (rp *repairer) repairOne(ctx context.Context, target *repairTarget) {

	plain, err := rp.obtainPlaintext(ctx, target)
	if plain.tempPath != "" {
		defer removeBestEffort(plain.tempPath)
	}

	if err != nil || plain.source == repairSourceNone {
		rp.summary.unrecoverable++
		writeDiagBestEffortf(
			rp.stderr,
			"reported unrecoverable %s (%s): %v\n",
			target.relPath,
			target.entry.Record.NodeID,
			err,
		)

		return
	}

	mtime := time.Unix(target.entry.Record.MtimeSec, int64(target.entry.Record.MtimeNsec)).UTC()
	res, err := rp.rewriteRemote(ctx, target, plain.path, mtime)
	if err != nil {
		rp.summary.failed++
		writeDiagBestEffortf(rp.stderr, "failed repair for %s: %v\n", target.relPath, err)

		return
	}

	if err := rp.updateStoreRecord(target, &res); err != nil {
		rp.summary.failed++
		writeDiagBestEffortf(rp.stderr, "failed manifest update for %s: %v\n", target.relPath, err)

		return
	}

	if plain.source == repairSourceLocal {
		rp.summary.repairedLocal++
	} else {
		rp.summary.repairedQuirk++
	}
}

// obtainPlaintext returns a verified local plaintext file for target, trying
// the local sync source first and falling back to a quirk-enabled download.
func (rp *repairer) obtainPlaintext(ctx context.Context, target *repairTarget) (repairPlaintext, error) {

	wantSHA1 := ""
	if target.entry.Record.HasSHA1 {
		wantSHA1 = hex.EncodeToString(target.entry.Record.SHA1[:])
	}

	if localPath, ok := rp.tryLocalSource(target.relPath, wantSHA1); ok {
		return repairPlaintext{path: localPath, source: repairSourceLocal}, nil
	}

	tmpPath, err := rp.downloadThroughQuirk(ctx, target, wantSHA1)
	if err != nil {
		return repairPlaintext{}, err
	}

	return repairPlaintext{path: tmpPath, source: repairSourceQuirk, tempPath: tmpPath}, nil
}

// tryLocalSource checks whether sourceDir/relPath exists and matches wantSHA1.
func (rp *repairer) tryLocalSource(relPath, wantSHA1 string) (string, bool) {

	if rp.sourceDir == "" || wantSHA1 == "" {
		return "", false
	}

	full := filepath.Join(rp.sourceDir, filepath.FromSlash(relPath))
	got, err := fileSHA1Hex(full)
	if err != nil || got != wantSHA1 {
		return "", false
	}

	return full, true
}

// downloadThroughQuirk downloads target's remote copy using target.readerQuirk
// into a temporary file and verifies its SHA-1 against wantSHA1.
func (rp *repairer) downloadThroughQuirk(
	ctx context.Context,
	target *repairTarget,
	wantSHA1 string,
) (string, error) {

	reader, err := rp.downloader.OpenWithQuirk(ctx, target.entry.Record.NodeID, 0, -1, target.readerQuirk)
	if err != nil {
		return "", fmt.Errorf("download with quirk %q: %w", target.readerQuirk, err)
	}

	tmp, err := os.CreateTemp("", "neutron-repair-*")
	if err != nil {
		return "", errors.Join(fmt.Errorf("create temp repair file: %w", err), reader.Close())
	}

	tmpPath := tmp.Name()
	//nolint:gosec // G401: Proton Drive XAttr uses SHA-1 content digests
	h := sha1.New()
	_, copyErr := io.Copy(io.MultiWriter(tmp, h), reader)
	readerCloseErr := reader.Close()
	fileCloseErr := tmp.Close()
	if copyErr != nil || readerCloseErr != nil || fileCloseErr != nil {
		removeBestEffort(tmpPath)
		return "", errors.Join(copyErr, readerCloseErr, fileCloseErr)
	}

	got := hex.EncodeToString(h.Sum(nil))
	if wantSHA1 != "" && got != wantSHA1 {
		removeBestEffort(tmpPath)
		return "", fmt.Errorf("%w: quirk download sha1 %s != %s", errRestoreSHA1Mismatch, got, wantSHA1)
	}

	return tmpPath, nil
}

// rewriteRemote uploads plainPath using either revision or replace mode.
func (rp *repairer) rewriteRemote(
	ctx context.Context,
	target *repairTarget,
	plainPath string,
	mtime time.Time,
) (upload.Result, error) {

	if target.repairMode == cryptomodel.RepairModeReplace {
		return rp.rewriteReplace(ctx, target, plainPath, mtime)
	}

	return rp.rewriteRevision(ctx, target.entry.Record.NodeID, plainPath, mtime)
}

// rewriteRevision uploads a new revision on existing fileID.
func (rp *repairer) rewriteRevision(
	ctx context.Context,
	fileID string,
	plainPath string,
	mtime time.Time,
) (upload.Result, error) {

	//nolint:gosec // G304: plainPath is validated local source or temp repair file
	f, err := os.Open(plainPath)
	if err != nil {
		return upload.Result{}, fmt.Errorf("open repair plaintext: %w", err)
	}

	res, upErr := rp.uploader.UploadRevision(ctx, fileID, f, &upload.Options{ModificationTime: mtime})
	closeErr := f.Close()
	if upErr != nil {
		return upload.Result{}, errors.Join(fmt.Errorf("upload repaired revision: %w", upErr), closeErr)
	}

	if closeErr != nil {
		return upload.Result{}, fmt.Errorf("close repair plaintext: %w", closeErr)
	}

	return res, nil
}

// rewriteReplace trashes the old node (keeping it recoverable in Proton
// trash) and uploads a fresh node under the same parent folder and name.
func (rp *repairer) rewriteReplace(
	ctx context.Context,
	target *repairTarget,
	plainPath string,
	mtime time.Time,
) (upload.Result, error) {

	parentID, err := rp.resolveParentNodeID(ctx, target.entry.Dir, target.entry.Record.NodeID)
	if err != nil {
		return upload.Result{}, err
	}

	if trashErr := rp.nodes.Trash(ctx, target.entry.Record.NodeID); trashErr != nil {
		return upload.Result{}, fmt.Errorf("trash old node %s: %w", target.entry.Record.NodeID, trashErr)
	}

	//nolint:gosec // G304: plainPath is validated local source or temp repair file
	f, err := os.Open(plainPath)
	if err != nil {
		return upload.Result{}, fmt.Errorf("open repair plaintext: %w", err)
	}

	res, upErr := rp.uploader.Upload(ctx, parentID, target.entry.Name, f, &upload.Options{ModificationTime: mtime})
	closeErr := f.Close()
	if upErr != nil {
		return upload.Result{}, errors.Join(fmt.Errorf("upload replacement file: %w", upErr), closeErr)
	}

	if closeErr != nil {
		return upload.Result{}, fmt.Errorf("close repair plaintext: %w", closeErr)
	}

	return res, nil
}

// resolveParentNodeID finds the parent folder's Drive link ID for dir from
// the manifest store or falls back to the remote node's ParentID.
func (rp *repairer) resolveParentNodeID(ctx context.Context, dir, nodeID string) (string, error) {

	if id := rp.lookupStoredParentID(dir); id != "" {
		return id, nil
	}

	node, err := rp.nodes.Get(ctx, nodeID)
	if err != nil {
		return "", fmt.Errorf("resolve parent of %s: %w", nodeID, err)
	}

	return node.ParentID, nil
}

// lookupStoredParentID resolves dir's remote node ID from store metadata or
// parent records, returning empty if unavailable.
func (rp *repairer) lookupStoredParentID(dir string) string {

	if dir == "" {
		return rp.store.Meta().DestRootID
	}

	parentDir := path.Dir(dir)
	if parentDir == "." {
		parentDir = ""
	}

	if rec, err := rp.store.Get(parentDir, path.Base(dir)); err == nil {
		return rec.NodeID
	}

	return ""
}

// updateStoreRecord registers res.Writer and updates target's manifest record.
func (rp *repairer) updateStoreRecord(target *repairTarget, res *upload.Result) error {

	writerID, err := rp.store.RegisterWriter(store.WriterInfo{
		Tool:   res.Writer.Tool,
		Model:  res.Writer.Model,
		Format: res.Writer.Format,
	})
	if err != nil {
		return fmt.Errorf("register current writer: %w", err)
	}

	rec := target.entry.Record
	rec.NodeID = res.Node.ID
	rec.WriterID = writerID
	rec.Status = store.StatusSynced
	if err := rp.store.Put(target.entry.Dir, target.entry.Name, &rec); err != nil {
		return fmt.Errorf("put repaired record: %w", err)
	}

	return nil
}
