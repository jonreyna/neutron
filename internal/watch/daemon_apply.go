package watch

import (
	"context"
	"crypto/sha1" //nolint:gosec // G505: Proton Drive XAttr uses SHA-1 content digests
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/drive/events"
	"github.com/jonreyna/neutron/internal/drive/nodes"
	"github.com/jonreyna/neutron/internal/drive/upload"
	"github.com/jonreyna/neutron/internal/filter"
	"github.com/jonreyna/neutron/internal/pipeline"
	"github.com/jonreyna/neutron/internal/store"
	"github.com/jonreyna/neutron/internal/walk"
)

// runReconcile runs one full pipeline.Runner sync pass (without trashing
// when deletions are paused) and updates destRootID and status.json.
func (d *Daemon) runReconcile(ctx context.Context) error {

	scanner, err := walk.New(d.cfg.Source, &walk.Config{Excludes: d.matcher})
	if err != nil {
		return fmt.Errorf("create reconcile scanner: %w", err)
	}

	runner, err := pipeline.New(&pipeline.Config{
		Source:         d.cfg.Source,
		Dest:           d.cfg.Dest,
		Scanner:        scanner,
		Store:          d.cfg.Store,
		Backend:        d.cfg.Backend,
		FolderWorkers:  d.cfg.FolderWorkers,
		FileWorkers:    d.cfg.FileWorkers,
		MaxBufferBytes: d.cfg.MaxBufferBytes,
		OnChange:       d.cfg.OnChange,
		OnConflict:     d.cfg.OnConflict,
		Delete:         d.cfg.Delete && !d.delWin.paused,
		MaxDelete:      d.cfg.MaxDelete,
		Logger:         d.logger,
	})
	if err != nil {
		return fmt.Errorf("create reconcile pipeline: %w", err)
	}

	_, err = runner.Run(ctx)
	if err != nil && !errors.Is(err, pipeline.ErrMaxDeleteExceeded) {
		return fmt.Errorf("reconcile sync: %w", err)
	}

	if errors.Is(err, pipeline.ErrMaxDeleteExceeded) {
		d.delWin.paused = true
	}

	rootNode, resErr := d.cfg.Backend.ResolveDest(ctx, d.cfg.Dest, nodes.ResolveCreate)
	if resErr != nil {
		return fmt.Errorf("resolve watch destination: %w", resErr)
	}

	d.destRootID = rootNode.ID
	if err := d.finishReconcile(ctx); err != nil {
		return err
	}

	d.status.Reconciles++
	d.status.LastReconcile = time.Now().UTC()
	d.syncStatusFromState(ctx, d.status.State)

	return nil
}

// finishReconcile flushes the manifest store and runs any OnReconcile hook.
// Cancellation and fatal watch errors stop the daemon; transient failures
// are logged so watching continues.
func (d *Daemon) finishReconcile(ctx context.Context) error {

	if d.cfg.OnReconcile == nil {
		return nil
	}

	if err := d.cfg.Store.Flush(); err != nil {
		return fmt.Errorf("flush store after reconcile: %w", err)
	}

	err := d.cfg.OnReconcile(ctx)
	if err == nil {
		return nil
	}

	if errors.Is(err, context.Canceled) || isFatalWatchErr(err) {
		return fmt.Errorf("run reconcile hook: %w", err)
	}

	d.logger.WarnContext(ctx, "failed to run reconcile hook", slog.String(logKeyError, err.Error()))

	return nil
}

// pollRemoteEvents polls Drive volume events and feeds touched IDs into the
// manifest store's dirty set.
func (d *Daemon) pollRemoteEvents(ctx context.Context) error {

	evBackend, ok := d.cfg.Backend.(pipeline.EventBackendInterface)
	if !ok {
		return nil
	}

	meta := d.cfg.Store.Meta()
	res, err := evBackend.PollEvents(ctx, events.Cursor(meta.EventCursor))
	if errors.Is(err, api.ErrCursorExpired) {
		d.logger.WarnContext(ctx, "expired remote event cursor in watch mode; running reconcile")
		return d.runReconcile(ctx)
	}

	if err != nil {
		if isFatalWatchErr(err) {
			return fmt.Errorf("fatal remote event poll: %w", err)
		}

		d.logger.WarnContext(ctx, "failed remote event poll", slog.String(logKeyError, err.Error()))

		return nil
	}

	return d.recordPolledEvents(&meta, &res)
}

// recordPolledEvents persists polled dirty link IDs and the updated event
// cursor to the manifest store.
func (d *Daemon) recordPolledEvents(meta *store.Meta, res *events.PollResult) error {

	ids := make([]string, 0, len(res.Events))
	for _, ev := range res.Events {
		if ev.LinkID != "" {
			ids = append(ids, ev.LinkID)
		}
	}

	if len(ids) > 0 {
		if err := d.cfg.Store.AddDirty(ids...); err != nil {
			return fmt.Errorf("add dirty watch nodes: %w", err)
		}
	}

	if res.Cursor != "" {
		meta.EventCursor = string(res.Cursor)
		if err := d.cfg.Store.SetMeta(meta); err != nil {
			return fmt.Errorf("save watch event cursor: %w", err)
		}
	}

	return nil
}

// applyPairedMove executes an in-place Drive move/rename with zero block
// uploads and re-keys the manifest store (including entire subtrees).
// Pending changes at or below the old path move with it, and afterward the
// new path is checked again for changes that were being applied when the
// rename happened.
func (d *Daemon) applyPairedMove(ctx context.Context, mv pairedMove, now time.Time) error {

	delete(d.pending, mv.newRel)

	if mv.isDir {
		d.tree.rekeySubtree(mv.oldRel, mv.newRel)
	}

	oldP := splitRelPath(mv.oldRel)
	newP := splitRelPath(mv.newRel)
	if !isValidWatchName(newP.name) {
		delete(d.pending, mv.oldRel)
		return nil
	}

	d.carryPendingChanges(mv.oldRel, mv.newRel)

	rec, tracked := d.lookupSyncedRecord(oldP.dir, oldP.name)
	if !tracked {
		d.queueUntrackedMoveTarget(ctx, mv, now)
		return nil
	}

	dstParentID, err := d.ensureParentChain(ctx, newP.dir)
	if err != nil {
		return err
	}

	if _, err := d.cfg.Backend.MoveNode(ctx, rec.NodeID, dstParentID, newP.name); err != nil {
		if isFatalWatchErr(err) {
			return fmt.Errorf("fatal remote move %s: %w", mv.newRel, err)
		}

		d.logger.WarnContext(
			ctx,
			"failed remote move; falling back to upload and delete",
			slog.String(logKeyPath, mv.newRel),
			slog.String(logKeyError, err.Error()),
		)
		d.queueUntrackedMoveTarget(ctx, mv, now)
		d.queueChange(mv.oldRel, mv.isDir, true, now)

		return nil
	}

	if err := d.finishMovedSubtree(ctx, oldP, newP); err != nil {
		return err
	}

	d.queueMovedRescan(ctx, mv, now)

	return nil
}

// carryPendingChanges re-keys pending changes at oldRel or below it to the
// same place under newRel, so an edit, create or delete still waiting for
// its quiet period when its file or an ancestor folder was renamed is
// applied at the new path.
func (d *Daemon) carryPendingChanges(oldRel, newRel string) {

	oldPrefix := oldRel + "/"

	var carried []*pendingChange
	for rel, ch := range d.pending {
		dst := newRel
		if rel != oldRel {
			rest, ok := strings.CutPrefix(rel, oldPrefix)
			if !ok {
				continue
			}

			dst = path.Join(newRel, rest)
		}

		delete(d.pending, rel)
		ch.relPath = dst
		carried = append(carried, ch)
	}

	for _, ch := range carried {
		d.pending[ch.relPath] = ch
	}
}

// queueMovedRescan queues a check of the moved file, or of every file and
// folder in the moved folder, at its new path. A change that was already
// being applied when the rename happened found nothing at the old path and
// was dropped; the check uploads anything whose manifest record no longer
// matches the local file. It also watches every folder in a moved folder:
// one created just before the rename has no watch yet, because its create
// event, handled after the rename, named a path that was already gone.
func (d *Daemon) queueMovedRescan(ctx context.Context, mv pairedMove, now time.Time) {

	if !mv.isDir {
		d.queueRescan(mv.newRel, false, now)
		return
	}

	d.walkSubtree(mv.newRel, func(relPath string, isDir bool) {
		d.queueRescan(relPath, isDir, now)
		if isDir {
			d.tree.addOne(ctx, relPath)
		}
	})
}

// finishMovedSubtree re-keys the moved entry/subtree in the manifest store
// and updates status counters.
func (d *Daemon) finishMovedSubtree(ctx context.Context, oldP, newP relParts) error {

	if err := d.cfg.Store.MoveSubtree(oldP.dir, oldP.name, newP.dir, newP.name); err != nil {
		return fmt.Errorf("rekey moved subtree %s/%s -> %s/%s: %w", oldP.dir, oldP.name, newP.dir, newP.name, err)
	}

	if err := d.cfg.Store.Flush(); err != nil {
		return fmt.Errorf("flush store after move: %w", err)
	}

	d.status.Moves++
	d.syncStatusFromState(ctx, StateRunning)

	return nil
}

// queueUntrackedMoveTarget handles a rename whose source was not tracked
// (for example an editor temp file renamed over a real file).
func (d *Daemon) queueUntrackedMoveTarget(ctx context.Context, mv pairedMove, now time.Time) {

	if mv.isDir {
		d.watchAndScanNewDir(ctx, mv.newRel, now)
		return
	}

	d.queueChange(mv.newRel, false, false, now)
}

// applyPendingChange executes one ready coalesced upload, folder creation,
// or sliding-window delete.
func (d *Daemon) applyPendingChange(ctx context.Context, ch *pendingChange, now time.Time) error {

	if ch.isDelete {
		return d.applyDelete(ctx, ch, now)
	}

	return d.applyUpsert(ctx, ch, now)
}

// applyDelete trashes a locally deleted tracked item unless the sliding
// --max-delete cap pauses deletions.
func (d *Daemon) applyDelete(ctx context.Context, ch *pendingChange, now time.Time) error {

	if !d.cfg.Delete || d.localPathExists(ch.relPath) {
		return nil
	}

	parts := splitRelPath(ch.relPath)
	rec, tracked := d.lookupDeletableRecord(parts.dir, parts.name)
	if !tracked {
		return nil
	}

	if !d.delWin.allow(now, ch.relPath) {
		d.logger.WarnContext(
			ctx,
			"paused watch deletions after exceeding max-delete window",
			slog.String(logKeyPath, ch.relPath),
		)
		d.syncStatusFromState(ctx, StateRunning)

		return nil
	}

	return d.trashTrackedNode(ctx, parts.dir, parts.name, &rec, ch.relPath, now)
}

// trashTrackedNode calls TrashNodes remotely and removes the entry from the
// local manifest store.
func (d *Daemon) trashTrackedNode(
	ctx context.Context,
	dir string,
	name string,
	rec *store.Record,
	relPath string,
	now time.Time,
) error {

	trasher, ok := d.cfg.Backend.(pipeline.TrashBackendInterface)
	if !ok {
		return nil
	}

	if err := trasher.TrashNodes(ctx, rec.NodeID); err != nil && !errors.Is(err, api.ErrNotFound) {
		if isFatalWatchErr(err) {
			return fmt.Errorf("fatal remote trash %s: %w", relPath, err)
		}

		d.logger.WarnContext(
			ctx,
			"failed remote trash",
			slog.String(logKeyPath, relPath),
			slog.String(logKeyError, err.Error()),
		)

		return nil
	}

	if err := d.deleteFromStore(dir, name, rec.Kind); err != nil {
		return err
	}

	d.delWin.record(now)
	d.status.Deletes++
	d.syncStatusFromState(ctx, StateRunning)

	return nil
}

// deleteFromStore deletes a file record or directory subtree and flushes.
func (d *Daemon) deleteFromStore(dir, name string, kind store.Kind) error {

	var delErr error
	if kind == store.KindDir {
		delErr = d.cfg.Store.DeleteSubtree(dir, name)
	} else {
		delErr = d.cfg.Store.Delete(dir, name)
	}

	if delErr != nil {
		return fmt.Errorf("delete manifest record %s/%s: %w", dir, name, delErr)
	}

	if err := d.cfg.Store.Flush(); err != nil {
		return fmt.Errorf("flush store after delete: %w", err)
	}

	return nil
}

// applyUpsert creates a missing folder or uploads/revises a modified file.
func (d *Daemon) applyUpsert(ctx context.Context, ch *pendingChange, now time.Time) error {

	absPath := filepath.Join(d.cfg.Source, filepath.FromSlash(ch.relPath))
	info, ok := lstatSyncable(absPath)
	if !ok {
		return nil
	}

	parts := splitRelPath(ch.relPath)
	if !isValidWatchName(parts.name) {
		return nil
	}

	if info.IsDir() {
		_, ensureErr := d.ensureParentChain(ctx, ch.relPath)
		return ensureErr
	}

	return d.uploadOrReviseFile(ctx, ch, absPath, info, now)
}

// uploadOrReviseFile applies rules 1-3 for one changed local regular file,
// retrying with backoff when upload.ErrFileChanged occurs.
func (d *Daemon) uploadOrReviseFile(
	ctx context.Context,
	ch *pendingChange,
	absPath string,
	info os.FileInfo,
	now time.Time,
) error {

	parts := splitRelPath(ch.relPath)
	rec := d.lookupRecordPtr(parts.dir, parts.name)

	unchanged := d.isUnchangedSyncedFile(rec, info)
	if ch.rescan {
		unchanged = recordMatchesFile(rec, info)
	}

	if unchanged {
		return nil
	}

	parentID, err := d.ensureParentChain(ctx, parts.dir)
	if err != nil {
		return err
	}

	res, upErr := d.sendWatchFile(ctx, parentID, parts.name, absPath, info.ModTime(), rec)
	if errors.Is(upErr, upload.ErrFileChanged) {
		d.requeueAfterFileChanged(ch, now)
		return nil
	}

	if upErr != nil {
		return d.handleWatchUploadErr(ctx, ch.relPath, upErr)
	}

	if err := d.saveWatchUploadRecord(parts.dir, parts.name, info.ModTime(), &res); err != nil {
		return err
	}

	d.status.Uploads++
	d.syncStatusFromState(ctx, StateRunning)

	return nil
}

// handleWatchUploadErr aborts on fatal Drive errors and logs recoverable
// per-file errors.
func (d *Daemon) handleWatchUploadErr(ctx context.Context, relPath string, upErr error) error {

	if isFatalWatchErr(upErr) {
		return upErr
	}

	d.logger.WarnContext(
		ctx,
		"failed watch upload",
		slog.String(logKeyPath, relPath),
		slog.String(logKeyError, upErr.Error()),
	)

	return nil
}

// isUnchangedSyncedFile reports whether rec already matches info cleanly.
func (d *Daemon) isUnchangedSyncedFile(rec *store.Record, info os.FileInfo) bool {
	return recordMatchesFile(rec, info) && !d.cfg.Store.IsDirty(rec.NodeID)
}

// recordMatchesFile reports whether rec is a synced file record with info's
// size and modification time.
func recordMatchesFile(rec *store.Record, info os.FileInfo) bool {

	if rec == nil || rec.Kind != store.KindFile || rec.Status != store.StatusSynced {
		return false
	}

	mtime := info.ModTime()

	return rec.Size == info.Size() && rec.MtimeSec == mtime.Unix() && int(rec.MtimeNsec) == mtime.Nanosecond()
}

// sendWatchFile sends either a new file upload or a revision for a tracked
// file.
func (d *Daemon) sendWatchFile(
	ctx context.Context,
	parentID string,
	name string,
	absPath string,
	mtime time.Time,
	rec *store.Record,
) (upload.Result, error) {

	if isTrackedSyncedFile(rec) {
		return d.sendWatchRevision(ctx, rec.NodeID, name, absPath, mtime)
	}

	res, err := d.cfg.Backend.Upload(ctx, parentID, name, absPath, mtime)
	if err == nil {
		return res, nil
	}

	if conflict, ok := errors.AsType[*api.ConflictError](err); ok && conflict.ExistingID != "" &&
		d.cfg.OnConflict == pipeline.ConflictRevision {
		return d.uploadConflictRevision(ctx, conflict.ExistingID, name, absPath, mtime)
	}

	return upload.Result{}, fmt.Errorf("upload watch file %q: %w", name, err)
}

// isTrackedSyncedFile reports whether rec is an active synced file node.
func isTrackedSyncedFile(rec *store.Record) bool {
	return rec != nil && rec.Kind == store.KindFile && rec.NodeID != "" && rec.Status == store.StatusSynced
}

// sendWatchRevision uploads a new revision for an already tracked file
// unless OnChange is ChangeSkip.
func (d *Daemon) sendWatchRevision(
	ctx context.Context,
	nodeID string,
	name string,
	absPath string,
	mtime time.Time,
) (upload.Result, error) {

	if d.cfg.OnChange == pipeline.ChangeSkip {
		return upload.Result{}, nil
	}

	res, err := d.cfg.Backend.UploadRevision(ctx, nodeID, absPath, mtime)
	if err != nil {
		return upload.Result{}, fmt.Errorf("upload watch revision %q: %w", name, err)
	}

	return res, nil
}

// uploadConflictRevision resolves a name conflict by uploading a revision to
// existingID.
func (d *Daemon) uploadConflictRevision(
	ctx context.Context,
	existingID string,
	name string,
	absPath string,
	mtime time.Time,
) (upload.Result, error) {

	res, err := d.cfg.Backend.UploadRevision(ctx, existingID, absPath, mtime)
	if err != nil {
		return upload.Result{}, fmt.Errorf("upload conflict revision %q: %w", name, err)
	}

	return res, nil
}

// requeueAfterFileChanged schedules ch for retry after fileChangedBackoff.
func (d *Daemon) requeueAfterFileChanged(ch *pendingChange, now time.Time) {

	d.pending[ch.relPath] = &pendingChange{
		relPath:    ch.relPath,
		firstSeen:  now,
		lastSeen:   now,
		retryAfter: now.Add(fileChangedBackoff),
		isDir:      ch.isDir,
	}
}

// saveWatchUploadRecord persists a synced file record after a watch upload.
func (d *Daemon) saveWatchUploadRecord(dir, name string, mtime time.Time, res *upload.Result) error {

	if res.Node.ID == "" {
		return nil
	}

	writerID, err := d.registerWriter(res.Writer)
	if err != nil {
		return err
	}

	sum, hasSHA1 := decodeHexSHA1(res.SHA1)
	rec := store.Record{
		Kind:      store.KindFile,
		Size:      res.Size,
		MtimeSec:  mtime.Unix(),
		MtimeNsec: int32(mtime.Nanosecond()), //nolint:gosec // G115: bounded nanoseconds
		HasSHA1:   hasSHA1,
		SHA1:      sum,
		NodeID:    res.Node.ID,
		Status:    store.StatusSynced,
		WriterID:  writerID,
	}
	if err := d.cfg.Store.Put(dir, name, &rec); err != nil {
		return fmt.Errorf("put watch record %s/%s: %w", dir, name, err)
	}

	if err := d.cfg.Store.Flush(); err != nil {
		return fmt.Errorf("flush store after upload: %w", err)
	}

	return nil
}

// ensureParentChain ensures every folder segment in relDir exists remotely
// and in the manifest store, returning relDir's remote node ID.
func (d *Daemon) ensureParentChain(ctx context.Context, relDir string) (string, error) {

	if relDir == "" || relDir == "." {
		return d.destRootID, nil
	}

	parts := splitRelPath(relDir)
	if rec := d.lookupRecordPtr(parts.dir, parts.name); rec != nil && rec.Kind == store.KindDir && rec.NodeID != "" {
		return rec.NodeID, nil
	}

	parentID, err := d.ensureParentChain(ctx, parts.dir)
	if err != nil {
		return "", err
	}

	return d.createAndStoreFolder(ctx, parts.dir, parts.name, relDir, parentID)
}

// createAndStoreFolder creates one remote folder (accepting an existing
// folder on conflict) and writes its manifest record.
func (d *Daemon) createAndStoreFolder(
	ctx context.Context,
	parentDir string,
	name string,
	relDir string,
	parentID string,
) (string, error) {

	mtime := d.dirModTime(relDir)
	node, err := d.cfg.Backend.CreateFolder(ctx, parentID, name, mtime)
	nodeID := node.ID
	if conflict, ok := errors.AsType[*api.ConflictError](err); ok && conflict.ExistingID != "" {
		nodeID = conflict.ExistingID
		err = nil
	}

	if err != nil {
		return "", fmt.Errorf("create watch folder %q: %w", relDir, err)
	}

	rec := store.Record{
		Kind:      store.KindDir,
		MtimeSec:  mtime.Unix(),
		MtimeNsec: int32(mtime.Nanosecond()), //nolint:gosec // G115: bounded nanoseconds
		NodeID:    nodeID,
		Status:    store.StatusSynced,
	}
	if putErr := d.cfg.Store.Put(parentDir, name, &rec); putErr != nil {
		return "", fmt.Errorf("put watch folder record %q: %w", relDir, putErr)
	}

	return nodeID, nil
}

// dirModTime returns the local modification time for relDir, falling back to
// [time.Now] in UTC.
func (d *Daemon) dirModTime(relDir string) time.Time {

	absDir := filepath.Join(d.cfg.Source, filepath.FromSlash(relDir))
	if info, err := os.Stat(absDir); err == nil {
		return info.ModTime().UTC()
	}

	return time.Now().UTC()
}

// registerWriter caches and registers w in the manifest store.
func (d *Daemon) registerWriter(w cryptomodel.WriterIdentity) (uint32, error) {

	d.writerMu.Lock()
	defer d.writerMu.Unlock()

	if d.writerID != 0 {
		return d.writerID, nil
	}

	id, err := d.cfg.Store.RegisterWriter(store.WriterInfo{
		Tool:   w.Tool,
		Model:  w.Model,
		Format: w.Format,
	})
	if err != nil {
		return 0, fmt.Errorf("register watch writer: %w", err)
	}

	d.writerID = id

	return id, nil
}

// lookupRecordPtr returns a pointer to the manifest record or nil if absent.
func (d *Daemon) lookupRecordPtr(dir, name string) *store.Record {

	rec, err := d.cfg.Store.Get(dir, name)
	if err != nil {
		return nil
	}

	return &rec
}

// lookupSyncedRecord returns a tracked synced record with a non-empty NodeID.
func (d *Daemon) lookupSyncedRecord(dir, name string) (store.Record, bool) {

	rec, err := d.cfg.Store.Get(dir, name)
	if err != nil || rec.NodeID == "" || rec.Status != store.StatusSynced {
		return store.Record{}, false
	}

	return rec, true
}

// lookupDeletableRecord returns a tracked non-trashed record with a NodeID.
func (d *Daemon) lookupDeletableRecord(dir, name string) (store.Record, bool) {

	rec, err := d.cfg.Store.Get(dir, name)
	if err != nil || rec.NodeID == "" || rec.Status == store.StatusTrashed {
		return store.Record{}, false
	}

	return rec, true
}

// localPathExists reports whether relPath currently exists on disk.
func (d *Daemon) localPathExists(relPath string) bool {

	absPath := filepath.Join(d.cfg.Source, filepath.FromSlash(relPath))
	_, err := os.Lstat(absPath)

	return err == nil
}

// lstatSyncable returns [os.Lstat] info when absPath is an existing regular
// file or directory (never following symlinks or special files).
func lstatSyncable(absPath string) (os.FileInfo, bool) {

	info, err := os.Lstat(absPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, false
		}

		return nil, false
	}

	if info.Mode()&os.ModeSymlink != 0 || (!info.IsDir() && !info.Mode().IsRegular()) {
		return nil, false
	}

	return info, true
}

// isValidWatchName reports whether name passes Proton Drive name rules.
func isValidWatchName(name string) bool {
	return filter.CheckName(name) == nil
}

// decodeHexSHA1 decodes a 40-char hex SHA-1 digest.
func decodeHexSHA1(s string) ([sha1.Size]byte, bool) {

	var out [sha1.Size]byte
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != sha1.Size {
		return out, false
	}

	copy(out[:], raw)

	return out, true
}

// isFatalWatchErr reports quota or human-verification errors that must halt
// the watch daemon immediately.
func isFatalWatchErr(err error) bool {
	return errors.Is(err, api.ErrQuotaExceeded) || errors.Is(err, api.ErrHumanVerification)
}
