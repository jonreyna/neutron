package pipeline

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path"
	"slices"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/store"
)

const (
	// DefaultMaxDelete is the default cap on items trashed in one sync run.
	DefaultMaxDelete = 100
	// trashBatchLimit caps node IDs per TrashNodes call.
	trashBatchLimit = 100
	// logKeyDeleteCount is the slog attribute key for delete candidate counts.
	logKeyDeleteCount = "count"
	// logKeyMaxDelete is the slog attribute key for the max-delete threshold.
	logKeyMaxDelete = "max_delete"
)

// runDeletePass implements rule 5: when Delete is enabled, moves locally
// deleted tracked items to Proton Drive trash, aborting before trashing
// anything if candidates exceed MaxDelete. A dry run checks MaxDelete the
// same way, then lists and counts what it would trash without trashing it.
func (r *Runner) runDeletePass(ctx context.Context, st *runState) error {

	if !r.delete || isRunStopped(ctx, st) {
		return nil
	}

	candidates := st.takeDeleteCandidates()
	if len(candidates) == 0 {
		return nil
	}

	if err := r.checkMaxDelete(ctx, st, len(candidates)); err != nil {
		return err
	}

	if r.dryRun {
		r.reportDryRunDeletes(ctx, st, candidates)

		return nil
	}

	trasher, ok := r.backend.(TrashBackendInterface)
	if !ok {
		return nil
	}

	r.trashAllCandidates(ctx, st, trasher, candidates)

	return nil
}

// reportDryRunDeletes logs each item a real run would trash, in the order
// it would trash them, and counts them as trashed for the dry run's
// summary, the way a dry run counts the files it would upload.
func (r *Runner) reportDryRunDeletes(ctx context.Context, st *runState, candidates []store.Entry) {

	sortDeleteCandidates(candidates)

	for i := range candidates {
		r.logger.InfoContext(
			ctx,
			"dry run selected for trash",
			slog.String(logKeyPath, entryRelPath(&candidates[i])),
			slog.String(logKeyNodeID, candidates[i].Record.NodeID),
		)
	}

	st.trashed.Add(int64(len(candidates)))
}

// checkMaxDelete aborts before trashing anything when count exceeds MaxDelete.
func (r *Runner) checkMaxDelete(ctx context.Context, st *runState, count int) error {

	if r.maxDelete <= 0 || count <= r.maxDelete {
		return nil
	}

	st.deletesAborted.Store(true)
	r.logger.WarnContext(
		ctx,
		"aborted delete pass; exceeded max-delete limit",
		slog.Int(logKeyDeleteCount, count),
		slog.Int(logKeyMaxDelete, r.maxDelete),
	)

	return fmt.Errorf("%w: %d items exceed limit %d", ErrMaxDeleteExceeded, count, r.maxDelete)
}

// trashAllCandidates sorts candidates and trashes them in bounded batches.
func (r *Runner) trashAllCandidates(
	ctx context.Context,
	st *runState,
	trasher TrashBackendInterface,
	candidates []store.Entry,
) {

	sortDeleteCandidates(candidates)

	for start := 0; start < len(candidates); start += trashBatchLimit {
		if isRunStopped(ctx, st) {
			return
		}

		end := min(start+trashBatchLimit, len(candidates))
		r.trashCandidateBatch(ctx, st, trasher, candidates[start:end])
	}
}

// trashCandidateBatch trashes one batch of candidates, falling back to
// per-item trash if any link in the batch is already gone or fails.
func (r *Runner) trashCandidateBatch(
	ctx context.Context,
	st *runState,
	trasher TrashBackendInterface,
	batch []store.Entry,
) {

	ids := make([]string, len(batch))
	for i := range batch {
		ids[i] = batch[i].Record.NodeID
	}

	err := r.retryTransient(ctx, st, func() error {
		return trasher.TrashNodes(ctx, ids...)
	})
	if err == nil {
		for i := range batch {
			r.finishTrashedEntry(ctx, st, &batch[i])
		}

		return
	}

	if isRunStopped(ctx, st) {
		return
	}

	for i := range batch {
		if isRunStopped(ctx, st) {
			return
		}

		r.trashSingleCandidate(ctx, st, trasher, &batch[i])
	}
}

// trashSingleCandidate trashes one locally deleted entry, treating
// api.ErrNotFound as already gone on the server.
func (r *Runner) trashSingleCandidate(
	ctx context.Context,
	st *runState,
	trasher TrashBackendInterface,
	entry *store.Entry,
) {

	err := r.retryTransient(ctx, st, func() error {
		return trasher.TrashNodes(ctx, entry.Record.NodeID)
	})
	if err != nil && !errors.Is(err, api.ErrNotFound) {
		r.recordTrashFailure(ctx, st, entry, err)
		return
	}

	r.finishTrashedEntry(ctx, st, entry)
}

// recordTrashFailure records a permanent trash failure unless ctx was
// canceled.
func (r *Runner) recordTrashFailure(ctx context.Context, st *runState, entry *store.Entry, err error) {

	if ctx.Err() != nil {
		return
	}

	r.recordFailure(st, Failure{
		RelPath: entryRelPath(entry),
		Kind:    entry.Record.Kind,
		Err:     err,
	})
	if entry.Record.Kind == store.KindDir {
		st.dirsFailed.Add(1)
	} else {
		st.filesFailed.Add(1)
	}
}

// finishTrashedEntry removes entry (or its subtree for directories) from the
// manifest store and updates counters and logs.
func (r *Runner) finishTrashedEntry(ctx context.Context, st *runState, entry *store.Entry) {

	st.markOwnTouched(entry.Record.NodeID)

	var delErr error
	if entry.Record.Kind == store.KindDir {
		delErr = r.store.DeleteSubtree(entry.Dir, entry.Name)
	} else {
		delErr = r.store.Delete(entry.Dir, entry.Name)
	}

	if delErr != nil {
		r.recordFailure(st, Failure{RelPath: entryRelPath(entry), Kind: entry.Record.Kind, Err: delErr})
		return
	}

	r.clearDirtyBestEffort(ctx, entry.Record.NodeID)
	st.trashed.Add(1)

	if r.logger.Enabled(ctx, slog.LevelDebug) {
		r.logger.DebugContext(
			ctx,
			"trashed remote item",
			slog.String(logKeyPath, entryRelPath(entry)),
			slog.String(logKeyNodeID, entry.Record.NodeID),
		)
	}
}

// entryRelPath returns the slash-separated relative path for entry.
func entryRelPath(entry *store.Entry) string {

	if entry.Dir == "" {
		return entry.Name
	}

	return path.Join(entry.Dir, entry.Name)
}

// sortDeleteCandidates sorts entries by Dir then Name for deterministic
// trashing order.
func sortDeleteCandidates(entries []store.Entry) {

	slices.SortFunc(entries, func(a, b store.Entry) int {
		if c := cmp.Compare(a.Dir, b.Dir); c != 0 {
			return c
		}

		return cmp.Compare(a.Name, b.Name)
	})
}
