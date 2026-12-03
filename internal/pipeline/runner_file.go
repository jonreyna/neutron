package pipeline

import (
	"context"
	"crypto/sha1" //nolint:gosec // G505: Proton Drive XAttr.Common.Digests.SHA1 requires SHA-1
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/upload"
	"github.com/jonreyna/neutron/internal/store"
)

// prepareWorker reads file tasks from st.prepCh, applies rules 1 through 4,
// reserves the byte budget, encrypts small files ahead of the network, and
// hands jobs to send workers.
func (r *Runner) prepareWorker(ctx context.Context, st *runState) {

	for task := range st.prepCh {
		if ctx.Err() != nil {
			continue
		}

		job, ok := r.prepareOne(ctx, st, &task, retryDeferAllowed)
		if !ok {
			continue
		}

		select {
		case st.sendCh <- job:
		case <-ctx.Done():
			st.budget.Release(job.reserved)
		}
	}
}

// sendWorker executes prepared small-file sends, streaming uploads, and
// revisions, releasing each job's byte budget on completion.
func (r *Runner) sendWorker(ctx context.Context, st *runState) {

	for job := range st.sendCh {
		r.executeJob(ctx, st, &job, retryDeferAllowed)
	}
}

// retryChangedFiles retries files deferred due to upload.ErrFileChanged once
// at the end of the run.
func (r *Runner) retryChangedFiles(ctx context.Context, st *runState) {

	if ctx.Err() != nil || st.fatal() != nil {
		return
	}

	st.changedMu.Lock()
	retries := st.changedRetries
	st.changedRetries = nil
	st.changedMu.Unlock()

	for i := range retries {
		if ctx.Err() != nil || st.fatal() != nil {
			return
		}

		job, ok := r.prepareOne(ctx, st, &retries[i], retryFinalPass)
		if !ok {
			continue
		}

		r.executeJob(ctx, st, &job, retryFinalPass)
	}
}

// prepareOne evaluates sync rules 1 through 4 for task and prepares a
// [preparedJob] when a remote upload or revision is required.
func (r *Runner) prepareOne(
	ctx context.Context,
	st *runState,
	task *fileTask,
	mode retryMode,
) (preparedJob, bool) {

	if isRule1Unchanged(task) {
		st.filesUnchanged.Add(1)
		return preparedJob{}, false
	}

	if task.hasRecord && task.record.NodeID != "" && task.dirty {
		return r.prepareDirtyFile(ctx, st, task, mode)
	}

	if task.hasRecord && task.record.Status == store.StatusSynced && task.record.NodeID != "" {
		return r.prepareChangedFile(ctx, st, task)
	}

	return r.prepareNewFile(ctx, st, task, mode)
}

// prepareDirtyFile implements rule 4 for a tracked file flagged dirty:
// verifies the remote node with one metadata call, recreates if gone/trashed,
// or applies conflict policy if modified remotely.
func (r *Runner) prepareDirtyFile(
	ctx context.Context,
	st *runState,
	task *fileTask,
	mode retryMode,
) (preparedJob, bool) {

	nodeID := task.record.NodeID
	r.backend.InvalidateNode(nodeID)

	alive, err := r.checkRemoteFileAlive(ctx, st, nodeID)
	if err != nil {
		if ctx.Err() == nil {
			r.failFile(st, task.relPath, err)
		}

		return preparedJob{}, false
	}

	if !alive {
		if !r.dryRun {
			r.deleteRecordBestEffort(ctx, task.relDir, task.name)
			r.clearDirtyBestEffort(ctx, nodeID)
		}

		task.hasRecord = false
		task.dirty = false

		return r.prepareNewFile(ctx, st, task, mode)
	}

	return r.resolveActiveDirtyFile(ctx, st, task)
}

// resolveActiveDirtyFile compares a still-active dirty remote file's SHA-1
// against local content and applies ConflictPolicy if they diverge.
func (r *Runner) resolveActiveDirtyFile(
	ctx context.Context,
	st *runState,
	task *fileTask,
) (preparedJob, bool) {

	nodeID := task.record.NodeID
	localSum, err := r.localFileSHA1(task.relPath)
	if err != nil {
		r.failFile(st, task.relPath, err)
		return preparedJob{}, false
	}

	remoteSum, hasRemote, err := r.remoteFileSHA1(ctx, st, nodeID)
	if err != nil {
		if ctx.Err() == nil {
			r.failFile(st, task.relPath, err)
		}

		return preparedJob{}, false
	}

	if !r.dryRun {
		r.clearDirtyBestEffort(ctx, nodeID)
	}

	return r.resolveDirtySums(ctx, st, task, localSum, remoteSum, hasRemote)
}

// resolveDirtySums decides a still-active dirty file from its SHA-1 sums:
// unchanged when the remote matches local, an ordinary local change when the
// remote still matches the last upload, and otherwise a conflict handled by
// ConflictPolicy.
func (r *Runner) resolveDirtySums(
	ctx context.Context,
	st *runState,
	task *fileTask,
	localSum [20]byte,
	remoteSum [20]byte,
	hasRemote bool,
) (preparedJob, bool) {

	switch {
	case hasRemote && remoteSum == localSum:
		if !r.dryRun {
			r.updateSyncedStat(st, task, localSum)
		}

		st.filesUnchanged.Add(1)

		return preparedJob{}, false

	case hasRemote && task.record.HasSHA1 && remoteSum == task.record.SHA1:
		return r.prepareLocalOnlyChange(ctx, st, task, localSum)

	case r.onConflict == ConflictSkip:
		r.recordConflictSkip(st, task, task.record.NodeID, "remote file changed")
		return preparedJob{}, false

	default:
		return r.buildRevisionJob(ctx, st, task, task.record.NodeID, localSum)
	}
}

// prepareLocalOnlyChange handles a dirty file whose remote content is still
// what was last uploaded: only its metadata changed remotely (a rename or
// move, often this tool's own), so the local edit is an ordinary rule 2
// change rather than a conflict.
func (r *Runner) prepareLocalOnlyChange(
	ctx context.Context,
	st *runState,
	task *fileTask,
	localSum [20]byte,
) (preparedJob, bool) {

	if r.onChange == ChangeSkip {
		st.filesSkippedChanged.Add(1)
		return preparedJob{}, false
	}

	return r.buildRevisionJob(ctx, st, task, task.record.NodeID, localSum)
}

// prepareChangedFile implements rule 2 for a tracked file whose size or mtime
// differs locally: hashes once, skips if SHA-1 still matches, otherwise
// uploads a revision or skips per ChangePolicy.
func (r *Runner) prepareChangedFile(
	ctx context.Context,
	st *runState,
	task *fileTask,
) (preparedJob, bool) {

	localSum, err := r.localFileSHA1(task.relPath)
	if err != nil {
		r.failFile(st, task.relPath, err)
		return preparedJob{}, false
	}

	if task.record.HasSHA1 && localSum == task.record.SHA1 {
		if !r.dryRun {
			r.updateSyncedStat(st, task, localSum)
		}

		st.filesUnchanged.Add(1)

		return preparedJob{}, false
	}

	if r.onChange == ChangeSkip {
		st.filesSkippedChanged.Add(1)
		return preparedJob{}, false
	}

	return r.buildRevisionJob(ctx, st, task, task.record.NodeID, localSum)
}

// prepareNewFile prepares a small file ahead of the network under the byte
// budget or schedules a streaming upload for larger files.
func (r *Runner) prepareNewFile(
	ctx context.Context,
	st *runState,
	task *fileTask,
	mode retryMode,
) (preparedJob, bool) {

	if r.dryRun {
		st.filesUploaded.Add(1)
		return preparedJob{}, false
	}

	if task.size > upload.BlockSize {
		reserved, err := r.acquireBudget(ctx, st, upload.BlockSize)
		if err != nil {
			return preparedJob{}, false
		}

		return preparedJob{
			task:     *task,
			reserved: reserved,
			stream:   true,
		}, true
	}

	reserved, err := r.acquireBudget(ctx, st, task.size)
	if err != nil {
		return preparedJob{}, false
	}

	absPath := r.absPath(task.relPath)
	prep, err := r.backend.Prepare(ctx, task.parentID, task.name, absPath, task.mtime)
	if err != nil {
		st.budget.Release(reserved)
		r.handlePrepareError(st, task, err, mode)

		return preparedJob{}, false
	}

	return preparedJob{
		task:     *task,
		prepared: prep,
		reserved: reserved,
	}, true
}

// buildRevisionJob reserves streaming budget for a new revision upload.
func (r *Runner) buildRevisionJob(
	ctx context.Context,
	st *runState,
	task *fileTask,
	nodeID string,
	localSum [20]byte,
) (preparedJob, bool) {

	if r.dryRun {
		st.filesRevised.Add(1)
		return preparedJob{}, false
	}

	reserved, err := r.acquireBudget(ctx, st, min(task.size, upload.BlockSize))
	if err != nil {
		return preparedJob{}, false
	}

	return preparedJob{
		task:         *task,
		reserved:     reserved,
		targetNodeID: nodeID,
		localSHA1:    localSum,
		hasSHA1:      true,
	}, true
}

// executeJob sends job to Drive with retries, conflict adoption, stale-node
// recovery, and guaranteed byte-budget release.
func (r *Runner) executeJob(ctx context.Context, st *runState, job *preparedJob, mode retryMode) {

	defer st.budget.Release(job.reserved)

	if ctx.Err() != nil {
		return
	}

	if job.targetNodeID != "" {
		r.executeRevisionJob(ctx, st, job, mode)
		return
	}

	r.executeNewFileJob(ctx, st, job, mode)
}

// executeNewFileJob sends a prepared or streaming new file and handles
// Proton Code 2500 collisions under rule 3.
func (r *Runner) executeNewFileJob(ctx context.Context, st *runState, job *preparedJob, mode retryMode) {

	var res upload.Result
	err := r.retryTransient(ctx, st, func() error {
		var sendErr error
		if job.stream || job.prepared == nil {
			res, sendErr = r.backend.Upload(
				ctx,
				job.task.parentID,
				job.task.name,
				r.absPath(job.task.relPath),
				job.task.mtime,
			)
		} else {
			res, sendErr = job.prepared.Send(ctx)
		}

		if sendErr != nil {
			return fmt.Errorf("upload %q: %w", job.task.relPath, sendErr)
		}

		return nil
	})
	if err == nil {
		r.recordUploadedFile(ctx, st, &job.task, &res, uploadCreated)
		return
	}

	if conflict, ok := errors.AsType[*api.ConflictError](err); ok && conflict.ExistingID != "" {
		r.handleFileConflict(ctx, st, job, conflict.ExistingID, mode)
		return
	}

	r.handleUploadError(st, &job.task, err, mode)
}

// executeRevisionJob uploads a new revision on job.targetNodeID, falling back
// to a fresh upload if the remote node returned 2501 (deleted remotely).
func (r *Runner) executeRevisionJob(ctx context.Context, st *runState, job *preparedJob, mode retryMode) {

	var res upload.Result
	err := r.retryTransient(ctx, st, func() error {
		var upErr error
		res, upErr = r.backend.UploadRevision(ctx, job.targetNodeID, r.absPath(job.task.relPath), job.task.mtime)

		if upErr != nil {
			return fmt.Errorf("upload revision %q: %w", job.task.relPath, upErr)
		}

		return nil
	})
	if err == nil {
		r.recordUploadedFile(ctx, st, &job.task, &res, uploadRevised)
		return
	}

	if errors.Is(err, api.ErrNotFound) {
		r.deleteRecordBestEffort(ctx, job.task.relDir, job.task.name)
		job.targetNodeID = ""
		job.stream = true
		r.executeNewFileJob(ctx, st, job, mode)

		return
	}

	r.handleUploadError(st, &job.task, err, mode)
}

// handleFileConflict implements rule 3: compares the conflicting remote
// file's SHA-1 against the local file to adopt matching uploads or apply
// ConflictPolicy.
func (r *Runner) handleFileConflict(
	ctx context.Context,
	st *runState,
	job *preparedJob,
	existingID string,
	mode retryMode,
) {

	localSum, err := r.jobSHA1(job)
	if err != nil {
		r.failFile(st, job.task.relPath, err)
		return
	}

	remoteSum, hasRemote, err := r.remoteFileSHA1(ctx, st, existingID)
	if err != nil {
		if ctx.Err() == nil {
			r.failFile(st, job.task.relPath, err)
		}

		return
	}

	if hasRemote && remoteSum == localSum {
		r.adoptExistingFile(ctx, st, &job.task, existingID, localSum)
		return
	}

	if r.onConflict == ConflictSkip {
		r.recordConflictSkip(st, &job.task, existingID, "remote file differs")
		return
	}

	job.targetNodeID = existingID
	r.executeRevisionJob(ctx, st, job, mode)
}

// adoptExistingFile records an existing matching remote file as synced under
// the external writer provenance without uploading blocks.
func (r *Runner) adoptExistingFile(
	ctx context.Context,
	st *runState,
	task *fileTask,
	nodeID string,
	sum [20]byte,
) {

	writerID, err := r.externalWriterID(st)
	if err != nil {
		r.failFile(st, task.relPath, err)
		return
	}

	rec := store.Record{
		Kind:      store.KindFile,
		Size:      task.size,
		MtimeSec:  task.mtime.Unix(),
		MtimeNsec: int32(task.mtime.Nanosecond()), //nolint:gosec // G115: Nanosecond is in [0, 999_999_999]
		HasSHA1:   true,
		SHA1:      sum,
		NodeID:    nodeID,
		Status:    store.StatusSynced,
		WriterID:  writerID,
	}
	if err := r.store.Put(task.relDir, task.name, &rec); err != nil {
		r.failFile(st, task.relPath, err)
		return
	}

	st.filesAdopted.Add(1)
	r.logger.DebugContext(
		ctx,
		"adopted existing file",
		slog.String(logKeyPath, task.relPath),
		slog.String(logKeyNodeID, nodeID),
	)
}

// recordUploadedFile writes the manifest record for a committed upload or
// revision and updates summary counters.
func (r *Runner) recordUploadedFile(
	ctx context.Context,
	st *runState,
	task *fileTask,
	res *upload.Result,
	kind uploadKind,
) {

	writerID, err := r.registerWriterID(st, res.Writer)
	if err != nil {
		r.failFile(st, task.relPath, err)
		return
	}

	sum, hasSHA1 := parseHexSHA1(res.SHA1)
	rec := store.Record{
		Kind:      store.KindFile,
		Size:      res.Size,
		MtimeSec:  task.mtime.Unix(),
		MtimeNsec: int32(task.mtime.Nanosecond()), //nolint:gosec // G115: Nanosecond is in [0, 999_999_999]
		HasSHA1:   hasSHA1,
		SHA1:      sum,
		NodeID:    res.Node.ID,
		Status:    store.StatusSynced,
		WriterID:  writerID,
	}
	if err := r.store.Put(task.relDir, task.name, &rec); err != nil {
		r.failFile(st, task.relPath, err)
		return
	}

	st.markOwnTouched(res.Node.ID)
	st.bytesUploaded.Add(res.Size)
	if r.observer != nil && r.observer.OnUploaded != nil {
		r.observer.OnUploaded(task.relPath, res.Node.ID, res.SHA1)
	}
	if kind == uploadRevised {
		st.filesRevised.Add(1)
		if r.logger.Enabled(ctx, slog.LevelDebug) {
			r.logger.DebugContext(
				ctx,
				"uploaded revision",
				slog.String(logKeyPath, task.relPath),
				slog.String(logKeyNodeID, res.Node.ID),
			)
		}

		return
	}

	st.filesUploaded.Add(1)
	if r.logger.Enabled(ctx, slog.LevelDebug) {
		r.logger.DebugContext(
			ctx,
			"uploaded file",
			slog.String(logKeyPath, task.relPath),
			slog.String(logKeyNodeID, res.Node.ID),
		)
	}
}

// deleteRecordBestEffort removes a stale file manifest entry, logging any
// error.
func (r *Runner) deleteRecordBestEffort(ctx context.Context, dir, name string) {

	if err := r.store.Delete(dir, name); err != nil {
		r.logger.WarnContext(
			ctx,
			"failed to delete stale record",
			slog.String(logKeyPath, name),
			slog.String(logKeyError, err.Error()),
		)
	}
}

// recordConflictSkip persists a skipped_conflict manifest record.
func (r *Runner) recordConflictSkip(st *runState, task *fileTask, nodeID, detail string) {

	if !r.dryRun {
		rec := store.Record{
			Kind:      store.KindFile,
			Size:      task.size,
			MtimeSec:  task.mtime.Unix(),
			MtimeNsec: int32(task.mtime.Nanosecond()), //nolint:gosec // G115: Nanosecond is in [0, 999_999_999]
			NodeID:    nodeID,
			Status:    store.StatusSkippedConflict,
			Detail:    detail,
		}
		if err := r.store.Put(task.relDir, task.name, &rec); err != nil {
			r.failFile(st, task.relPath, err)
			return
		}
	}

	st.filesSkippedConflict.Add(1)
}

// updateSyncedStat updates a tracked file's mtime and size in store after
// verifying its SHA-1 did not change.
func (r *Runner) updateSyncedStat(st *runState, task *fileTask, sum [20]byte) {

	rec := task.record
	rec.Size = task.size
	rec.MtimeSec = task.mtime.Unix()
	rec.MtimeNsec = int32(task.mtime.Nanosecond()) //nolint:gosec // G115: Nanosecond is in [0, 999_999_999]
	rec.HasSHA1 = true
	rec.SHA1 = sum
	rec.Status = store.StatusSynced
	if err := r.store.Put(task.relDir, task.name, &rec); err != nil {
		r.failFile(st, task.relPath, err)
	}
}

// checkRemoteFileAlive verifies nodeID exists and is an active remote file.
func (r *Runner) checkRemoteFileAlive(ctx context.Context, st *runState, nodeID string) (bool, error) {

	alive := false
	err := r.retryTransient(ctx, st, func() error {
		node, getErr := r.backend.GetNode(ctx, nodeID)
		if getErr != nil {
			return fmt.Errorf("get dirty file %s: %w", nodeID, getErr)
		}

		if node.State == api.LinkStateActive && node.IsFile() {
			alive = true
		}

		return nil
	})
	if errors.Is(err, api.ErrNotFound) {
		return false, nil
	}

	return alive, err
}

// remoteFileSHA1 fetches and decrypts nodeID's remote SHA-1 with retries.
func (r *Runner) remoteFileSHA1(ctx context.Context, st *runState, nodeID string) ([20]byte, bool, error) {

	var (
		sum [20]byte
		ok  bool
	)

	err := r.retryTransient(ctx, st, func() error {
		var attrErr error
		sum, ok, attrErr = r.backend.RemoteSHA1(ctx, nodeID)
		if attrErr != nil {
			return fmt.Errorf("read remote sha1 %s: %w", nodeID, attrErr)
		}

		return nil
	})

	return sum, ok, err
}

// acquireBudget reserves up to n bytes (capped at maxBufferBytes) from
// st.budget and updates PeakBufferBytes.
func (r *Runner) acquireBudget(ctx context.Context, st *runState, n int64) (int64, error) {

	if n <= 0 {
		return 0, nil
	}

	reserve := min(n, r.maxBufferBytes)
	if err := st.budget.Acquire(ctx, reserve); err != nil {
		return 0, fmt.Errorf("acquire buffer budget: %w", err)
	}

	st.recordPeakBudget()

	return reserve, nil
}

// handlePrepareError routes Prepare failures to fatal stop, ErrFileChanged
// deferral, or permanent file failure.
func (r *Runner) handlePrepareError(st *runState, task *fileTask, err error, mode retryMode) {

	if isFatalError(err) {
		st.tripFatal(err)
		return
	}

	r.handleUploadError(st, task, err, mode)
}

// handleUploadError defers ErrFileChanged once or records a permanent file
// failure when the run was not canceled.
func (r *Runner) handleUploadError(st *runState, task *fileTask, err error, mode retryMode) {

	if isFatalError(err) {
		st.tripFatal(err)
		return
	}

	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return
	}

	if mode == retryDeferAllowed && errors.Is(err, upload.ErrFileChanged) {
		st.deferChanged(task)
		return
	}

	r.failFile(st, task.relPath, err)
}

// failFile increments FilesFailed and records a file failure on st.
func (r *Runner) failFile(st *runState, relPath string, err error) {

	st.filesFailed.Add(1)
	r.recordFailure(st, Failure{RelPath: relPath, Kind: store.KindFile, Err: err})
}

// jobSHA1 returns job's cached local SHA-1 or hashes the local file once.
func (r *Runner) jobSHA1(job *preparedJob) ([20]byte, error) {

	if job.hasSHA1 {
		return job.localSHA1, nil
	}

	return r.localFileSHA1(job.task.relPath)
}

// localFileSHA1 reads the file at relPath once and computes its SHA-1 digest.
func (r *Runner) localFileSHA1(relPath string) ([20]byte, error) {

	absPath := r.absPath(relPath)

	//nolint:gosec // G304: absPath comes from validated local sync source walk
	f, err := os.Open(absPath)
	if err != nil {
		return [20]byte{}, fmt.Errorf("open %s for sha1: %w", relPath, err)
	}

	//nolint:gosec // G401: Proton Drive XAttr.Common.Digests.SHA1 requires SHA-1
	h := sha1.New()
	_, copyErr := io.Copy(h, f)
	closeErr := f.Close()
	if copyErr != nil {
		return [20]byte{}, fmt.Errorf("hash %s: %w", relPath, copyErr)
	}

	if closeErr != nil {
		return [20]byte{}, fmt.Errorf("close %s: %w", relPath, closeErr)
	}

	var out [20]byte
	h.Sum(out[:0])

	return out, nil
}

// absPath converts a slash-separated relative path under r.source to a local
// filesystem path.
func (r *Runner) absPath(relPath string) string {

	return filepath.Join(r.source, filepath.FromSlash(relPath))
}

// isRule1Unchanged reports whether task matches a clean synced record with
// identical size and modification timestamp.
func isRule1Unchanged(task *fileTask) bool {

	if !task.hasRecord || task.dirty {
		return false
	}

	rec := &task.record
	if rec.Status != store.StatusSynced || rec.NodeID == "" {
		return false
	}

	return rec.Size == task.size &&
		rec.MtimeSec == task.mtime.Unix() &&
		int(rec.MtimeNsec) == task.mtime.Nanosecond()
}
