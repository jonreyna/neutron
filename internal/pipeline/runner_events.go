package pipeline

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/events"
	"github.com/jonreyna/neutron/internal/store"
)

const (
	// logKeyEventCursor is the slog attribute key for Drive event cursors.
	logKeyEventCursor = "cursor"
	// logKeyEventCount is the slog attribute key for polled event counts.
	logKeyEventCount = "events"
)

// syncEventsBeforeWalk implements rule 0: polls Drive volume events since
// the saved cursor, marks every touched node dirty, and saves the new cursor.
// On api.ErrCursorExpired it enables a one-run full destination verification.
func (r *Runner) syncEventsBeforeWalk(
	ctx context.Context,
	st *runState,
	destRootID string,
) error {

	evBackend, ok := r.backend.(EventBackendInterface)
	if !ok {
		return nil
	}

	meta := r.store.Meta()
	res, err := evBackend.PollEvents(ctx, events.Cursor(meta.EventCursor))
	if errors.Is(err, api.ErrCursorExpired) {
		r.enableFullVerify(ctx, st, meta.EventCursor, string(res.Cursor))
		return nil
	}

	if err != nil {
		return r.handleEventPollError(st, "poll remote events", err)
	}

	return r.applyPolledEvents(ctx, st, &meta, destRootID, &res)
}

// enableFullVerify switches this run to verify every tracked node once.
func (r *Runner) enableFullVerify(ctx context.Context, st *runState, oldCursor, freshCursor string) {

	r.logger.WarnContext(
		ctx,
		"expired drive event cursor; verifying destination tree",
		slog.String(logKeyEventCursor, oldCursor),
	)
	st.verifyAll = true
	st.fullVerify.Store(true)
	st.runStartCursor = freshCursor
}

// applyPolledEvents records event counters, marks touched nodes dirty, and
// saves the updated cursor when not in dry-run mode.
func (r *Runner) applyPolledEvents(
	ctx context.Context,
	st *runState,
	meta *store.Meta,
	destRootID string,
	res *events.PollResult,
) error {

	st.eventsPolled.Add(int64(len(res.Events)))
	st.runStartCursor = string(res.Cursor)

	if r.dryRun {
		return nil
	}

	if err := r.markEventNodesDirty(res.Events); err != nil {
		return err
	}

	meta.EventCursor = string(res.Cursor)
	meta.DestRootID = destRootID

	if err := r.store.SetMeta(meta); err != nil {
		return fmt.Errorf("save event cursor: %w", err)
	}

	if len(res.Events) > 0 {
		r.logger.DebugContext(
			ctx,
			"applied remote drive events",
			slog.Int(logKeyEventCount, len(res.Events)),
			slog.String(logKeyEventCursor, meta.EventCursor),
		)
	}

	return nil
}

// advanceEventCursorAfterWalk drains events produced by this run's own
// writes so they are not re-checked as remote changes on the next run, while
// still marking any concurrent external changes dirty.
func (r *Runner) advanceEventCursorAfterWalk(
	ctx context.Context,
	st *runState,
	destRootID string,
) error {

	if r.dryRun || isRunStopped(ctx, st) {
		return nil
	}

	evBackend, ok := r.backend.(EventBackendInterface)
	if !ok {
		return nil
	}

	cursor := st.runStartCursor
	if cursor == "" {
		cursor = r.store.Meta().EventCursor
	}

	res, err := evBackend.PollEvents(ctx, events.Cursor(cursor))
	if errors.Is(err, api.ErrCursorExpired) {
		return r.saveRunMeta(destRootID, string(res.Cursor))
	}

	if err != nil {
		return r.handleEventPollError(st, "advance event cursor", err)
	}

	return r.commitPostWalkEvents(st, destRootID, cursor, &res)
}

// commitPostWalkEvents marks any concurrent external events dirty and saves
// the advanced event cursor.
func (r *Runner) commitPostWalkEvents(
	st *runState,
	destRootID string,
	prevCursor string,
	res *events.PollResult,
) error {

	externalIDs := st.filterExternalEventIDs(res.Events)
	if len(externalIDs) > 0 {
		if err := r.store.AddDirty(externalIDs...); err != nil {
			return fmt.Errorf("mark concurrent remote events dirty: %w", err)
		}
	}

	nextCursor := string(res.Cursor)
	if nextCursor == "" {
		nextCursor = prevCursor
	}

	return r.saveRunMeta(destRootID, nextCursor)
}

// handleEventPollError trips fatal stop on quota/CAPTCHA errors and wraps
// other poll errors.
func (*Runner) handleEventPollError(st *runState, op string, err error) error {

	if isFatalError(err) {
		st.tripFatal(err)
		return nil
	}

	return fmt.Errorf("%s: %w", op, err)
}

// isRunStopped reports whether the run context was canceled or hit a fatal
// quota/CAPTCHA stop.
func isRunStopped(ctx context.Context, st *runState) bool {
	return ctx.Err() != nil || st.fatal() != nil
}

// markEventNodesDirty persists every non-empty LinkID from evs into the
// store dirty set.
func (r *Runner) markEventNodesDirty(evs []events.Event) error {

	ids := make([]string, 0, len(evs))
	for _, ev := range evs {
		if ev.LinkID != "" {
			ids = append(ids, ev.LinkID)
		}
	}

	if len(ids) == 0 {
		return nil
	}

	if err := r.store.AddDirty(ids...); err != nil {
		return fmt.Errorf("mark event nodes dirty: %w", err)
	}

	return nil
}

// saveRunMeta updates meta.json with the destination root, latest event
// cursor, and completion timestamp.
func (r *Runner) saveRunMeta(destRootID, cursor string) error {

	meta := r.store.Meta()
	if destRootID != "" {
		meta.DestRootID = destRootID
	}

	if cursor != "" {
		meta.EventCursor = cursor
	}

	meta.LastRun = time.Now().UTC()
	if err := r.store.SetMeta(&meta); err != nil {
		return fmt.Errorf("save sync metadata: %w", err)
	}

	return nil
}
