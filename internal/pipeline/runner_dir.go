package pipeline

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/store"
	"github.com/jonreyna/neutron/internal/walk"
)

// folderWorker consumes directory tasks from st.dirs, ensures each folder
// exists remotely before scanning its children, and dispatches child dirs
// and files.
func (r *Runner) folderWorker(ctx context.Context, st *runState) {

	for {
		task, ok := st.dirs.pop()
		if !ok {
			return
		}

		r.processDir(ctx, st, &task)
		st.dirs.done()
	}
}

// processDir ensures task's remote folder exists, scans its local directory
// once, merges against store.Scan, and queues child folders and files.
func (r *Runner) processDir(ctx context.Context, st *runState, task *dirTask) {

	if ctx.Err() != nil {
		return
	}

	nodeID, ok := r.ensureRemoteDir(ctx, st, task)
	if !ok {
		return
	}

	res, err := r.scanner.ScanDir(task.relDir)
	if err != nil {
		if ctx.Err() == nil {
			st.dirsFailed.Add(1)
			r.recordFailure(st, Failure{RelPath: task.relDir, Kind: store.KindDir, Err: err})
		}

		return
	}

	r.emitWalkNotifications(st, &res)

	stored, err := r.loadStoredDir(task.relDir)
	if err != nil {
		st.dirsFailed.Add(1)
		r.recordFailure(st, Failure{RelPath: task.relDir, Kind: store.KindDir, Err: err})

		return
	}

	diff := compareDir(&res, stored)
	st.nowExcluded.Add(diff.nowExcluded)
	r.emitDeletedRecords(st, &diff)

	r.enqueueChildDirs(st, task.relDir, nodeID, diff.dirs)
	r.dispatchFiles(ctx, st, task.relDir, nodeID, diff.files)
}

// ensureRemoteDir verifies a dirty or missing folder exists remotely before
// any child directory or file is scanned or uploaded.
func (r *Runner) ensureRemoteDir(ctx context.Context, st *runState, task *dirTask) (string, bool) {

	if task.relDir == "" {
		return task.knownNodeID, true
	}

	if task.knownNodeID != "" && !task.dirty {
		st.dirsSynced.Add(1)
		return task.knownNodeID, true
	}

	if task.knownNodeID != "" && task.dirty {
		if nodeID, alive := r.verifyDirtyDir(ctx, st, task); alive {
			return nodeID, true
		}

		if ctx.Err() != nil {
			return "", false
		}
	}

	if r.dryRun {
		st.dirsCreated.Add(1)
		return "", true
	}

	return r.createRemoteDir(ctx, st, task)
}

// verifyDirtyDir re-checks a dirty remote folder with one GetNode call,
// deleting its stale manifest subtree if it was trashed or removed remotely.
func (r *Runner) verifyDirtyDir(ctx context.Context, st *runState, task *dirTask) (string, bool) {

	r.backend.InvalidateNode(task.knownNodeID)

	nodeID, alive, err := r.fetchDirtyDirState(ctx, st, task.knownNodeID)
	if err != nil {
		if ctx.Err() == nil {
			st.dirsFailed.Add(1)
			r.recordFailure(st, Failure{RelPath: task.relDir, Kind: store.KindDir, Err: err})
		}

		return "", false
	}

	if alive {
		if !r.dryRun {
			r.clearDirtyBestEffort(ctx, nodeID)
		}

		st.dirsSynced.Add(1)

		return nodeID, true
	}

	if !r.dryRun {
		r.deleteSubtreeBestEffort(ctx, task.parentDir, task.name)
		r.clearDirtyBestEffort(ctx, task.knownNodeID)
	}

	return "", false
}

// fetchDirtyDirState queries one dirty folder ID and reports whether it is
// still an active remote folder.
func (r *Runner) fetchDirtyDirState(ctx context.Context, st *runState, knownID string) (string, bool, error) {

	var (
		nodeID string
		alive  bool
	)

	err := r.retryTransient(ctx, st, func() error {
		node, getErr := r.backend.GetNode(ctx, knownID)
		if getErr != nil {
			return fmt.Errorf("get dirty folder %s: %w", knownID, getErr)
		}

		if node.State == api.LinkStateActive && node.IsFolder() {
			nodeID = node.ID
			alive = true
		}

		return nil
	})
	if errors.Is(err, api.ErrNotFound) {
		return "", false, nil
	}

	return nodeID, alive, err
}

// clearDirtyBestEffort removes nodeID from the store dirty set, logging any
// error.
func (r *Runner) clearDirtyBestEffort(ctx context.Context, nodeID string) {

	if err := r.store.ClearDirty(nodeID); err != nil {
		r.logger.WarnContext(
			ctx,
			"failed to clear dirty node",
			slog.String(logKeyNodeID, nodeID),
			slog.String(logKeyError, err.Error()),
		)
	}
}

// deleteSubtreeBestEffort deletes a stale directory subtree from store,
// logging any error.
func (r *Runner) deleteSubtreeBestEffort(ctx context.Context, dir, name string) {

	if err := r.store.DeleteSubtree(dir, name); err != nil {
		r.logger.WarnContext(
			ctx,
			"failed to delete stale subtree",
			slog.String(logKeyPath, name),
			slog.String(logKeyError, err.Error()),
		)
	}
}

// createRemoteDir creates task's folder under task.parentID with retries and
// Proton Code 2500 merge recovery, then writes the directory manifest record.
func (r *Runner) createRemoteDir(ctx context.Context, st *runState, task *dirTask) (string, bool) {

	var (
		nodeID  string
		created bool
	)

	err := r.retryTransient(ctx, st, func() error {
		node, createErr := r.backend.CreateFolder(ctx, task.parentID, task.name, task.mtime)
		if createErr == nil {
			nodeID = node.ID
			created = true

			return nil
		}

		if conflict, ok := errors.AsType[*api.ConflictError](createErr); ok && conflict.ExistingID != "" {
			nodeID = conflict.ExistingID
			return nil
		}

		return fmt.Errorf("create folder %q: %w", task.relDir, createErr)
	})
	if err != nil {
		if ctx.Err() == nil {
			st.dirsFailed.Add(1)
			r.recordFailure(st, Failure{RelPath: task.relDir, Kind: store.KindDir, Err: err})
		}

		return "", false
	}

	rec := store.Record{
		Kind:      store.KindDir,
		MtimeSec:  task.mtime.Unix(),
		MtimeNsec: int32(task.mtime.Nanosecond()), //nolint:gosec // G115: Nanosecond is in [0, 999_999_999]
		NodeID:    nodeID,
		Status:    store.StatusSynced,
	}
	if putErr := r.store.Put(task.parentDir, task.name, &rec); putErr != nil {
		st.dirsFailed.Add(1)
		r.recordFailure(st, Failure{RelPath: task.relDir, Kind: store.KindDir, Err: putErr})

		return "", false
	}

	if created {
		st.markOwnTouched(nodeID)
		st.dirsCreated.Add(1)
		r.logger.DebugContext(
			ctx,
			"created folder",
			slog.String(logKeyPath, task.relDir),
			slog.String(logKeyNodeID, nodeID),
		)
	} else {
		st.dirsSynced.Add(1)
	}

	return nodeID, true
}

// loadStoredDir collects all manifest entries directly inside relDir in
// sorted name order.
func (r *Runner) loadStoredDir(relDir string) ([]store.Entry, error) {

	var entries []store.Entry
	for entry, err := range r.store.Scan(relDir) {
		if err != nil {
			return nil, fmt.Errorf("scan store dir %q: %w", relDir, err)
		}

		entries = append(entries, entry)
	}

	return entries, nil
}

// emitWalkNotifications updates skip/exclude counters and invokes Observer
// callbacks for entries discovered in res.
func (r *Runner) emitWalkNotifications(st *runState, res *walk.DirResult) {

	r.emitExcludedEntries(st, res.Excluded)
	r.emitSkippedEntries(st, res.Skipped)
}

// emitExcludedEntries counts excluded entries and notifies Observer.OnExclude.
func (r *Runner) emitExcludedEntries(st *runState, excluded []walk.ExcludedEntry) {

	if len(excluded) == 0 {
		return
	}

	st.excluded.Add(int64(len(excluded)))
	if r.observer == nil || r.observer.OnExclude == nil {
		return
	}

	for _, ex := range excluded {
		r.observer.OnExclude(ex)
	}
}

// emitSkippedEntries counts skipped entries and notifies Observer.OnSkip.
func (r *Runner) emitSkippedEntries(st *runState, skipped []walk.SkippedEntry) {

	if len(skipped) == 0 {
		return
	}

	st.skipped.Add(int64(len(skipped)))
	if r.observer == nil || r.observer.OnSkip == nil {
		return
	}

	for _, sk := range skipped {
		r.observer.OnSkip(sk)
	}
}

// emitDeletedRecords reports tracked records absent locally and not excluded,
// and records them as rule-5 delete candidates.
func (r *Runner) emitDeletedRecords(st *runState, diff *dirDiff) {

	if len(diff.deleted) == 0 {
		return
	}

	st.locallyDeleted.Add(int64(len(diff.deleted)))
	st.addDeleteCandidates(diff.deleted)
	if r.observer == nil || r.observer.OnDeleted == nil {
		return
	}

	for i := range diff.deleted {
		e := &diff.deleted[i]
		r.observer.OnDeleted(e.Dir, e.Name, e.Record)
	}
}

// enqueueChildDirs pushes child directories onto the LIFO dirQueue in reverse
// name order so depth-first pops process them in ascending lexical order.
func (r *Runner) enqueueChildDirs(st *runState, relDir, parentID string, dirs []matchedDir) {

	for i := len(dirs) - 1; i >= 0; i-- {
		md := &dirs[i]
		knownID := ""
		dirty := false
		if md.hasRecord && md.record.Status == store.StatusSynced && md.record.NodeID != "" {
			knownID = md.record.NodeID
			dirty = st.verifyAll || r.store.IsDirty(knownID)
		}

		st.dirs.push(&dirTask{
			relDir:      md.entry.RelPath,
			parentDir:   relDir,
			name:        md.entry.Name,
			parentID:    parentID,
			knownNodeID: knownID,
			mtime:       md.entry.ModTime,
			dirty:       dirty,
		})
	}
}

// dispatchFiles streams accepted files from relDir into the bounded prepCh,
// applying backpressure to folder scanning so memory remains bounded.
func (r *Runner) dispatchFiles(
	ctx context.Context,
	st *runState,
	relDir string,
	parentID string,
	files []matchedFile,
) {

	for i := range files {
		mf := &files[i]
		dirty := mf.hasRecord && mf.record.NodeID != "" && (st.verifyAll || r.store.IsDirty(mf.record.NodeID))
		ft := fileTask{
			relDir:    relDir,
			name:      mf.entry.Name,
			relPath:   mf.entry.RelPath,
			parentID:  parentID,
			size:      mf.entry.Size,
			mtime:     mf.entry.ModTime,
			hasRecord: mf.hasRecord,
			record:    mf.record,
			dirty:     dirty,
		}

		select {
		case st.prepCh <- ft:
		case <-ctx.Done():
			return
		}
	}
}
