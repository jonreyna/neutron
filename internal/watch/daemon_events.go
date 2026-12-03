package watch

import (
	"context"
	"fmt"
	"path"
	"time"

	"github.com/jonreyna/neutron/internal/filter"
	"github.com/jonreyna/neutron/internal/inotify"
	"github.com/jonreyna/neutron/internal/walk"
)

// handleEventBatch processes one slice of kernel inotify events in order.
func (d *Daemon) handleEventBatch(ctx context.Context, evs []inotify.Event) error {

	now := time.Now()
	overflow := false

	for _, ev := range evs {
		if ev.IsOverflow() {
			overflow = true
			continue
		}

		if ev.Mask&inotify.MaskIgnored != 0 {
			d.tree.removeWD(ev.WD)
			continue
		}

		if err := d.handleOneEvent(ctx, ev, now); err != nil {
			return err
		}
	}

	if overflow {
		d.logger.WarnContext(ctx, "detected inotify queue overflow; running full reconcile")
		return d.runReconcile(ctx)
	}

	return nil
}

// handleOneEvent resolves ev's relative path, filters excluded entries, and
// updates pending moves, watches, or coalesced path changes.
func (d *Daemon) handleOneEvent(ctx context.Context, ev inotify.Event, now time.Time) error {

	if ev.Name == "" {
		return nil
	}

	dirRel, ok := d.tree.pathForWD(ev.WD)
	if !ok {
		return nil
	}

	relPath := ev.Name
	if dirRel != "" {
		relPath = path.Join(dirRel, ev.Name)
	}

	if isEventExcluded(d.matcher, relPath, ev) {
		return nil
	}

	if ev.Mask&inotify.MaskMovedFrom != 0 {
		d.recordMovedFrom(ev, relPath, now)
		return nil
	}

	if ev.Mask&inotify.MaskMovedTo != 0 {
		return d.handleMovedTo(ctx, ev, relPath, now)
	}

	d.handleModifyCreateDelete(ctx, ev, relPath, now)

	return nil
}

// isEventExcluded reports whether ev's path matches matcher for a file or
// directory.
func isEventExcluded(matcher *filter.Matcher, relPath string, ev inotify.Event) bool {

	if ev.IsDir() {
		_, excluded := matcher.MatchDir(relPath)
		return excluded
	}

	_, excluded := matcher.MatchFile(relPath)

	return excluded
}

// recordMovedFrom buffers an IN_MOVED_FROM event awaiting a matching cookie.
func (d *Daemon) recordMovedFrom(ev inotify.Event, relPath string, now time.Time) {

	if ev.Cookie == 0 {
		d.queueChange(relPath, ev.IsDir(), true, now)
		return
	}

	d.moves[ev.Cookie] = &pendingMove{
		oldRel: relPath,
		isDir:  ev.IsDir(),
		seenAt: now,
	}
}

// handleMovedTo pairs IN_MOVED_TO with a buffered IN_MOVED_FROM sharing the
// same cookie (triggering an in-place Drive move) or treats an unpaired
// IN_MOVED_TO as a create/upload.
func (d *Daemon) handleMovedTo(
	ctx context.Context,
	ev inotify.Event,
	newRel string,
	now time.Time,
) error {

	if ev.Cookie != 0 {
		if mv, found := d.moves[ev.Cookie]; found {
			delete(d.moves, ev.Cookie)
			return d.applyPairedMove(ctx, pairedMove{
				oldRel: mv.oldRel,
				newRel: newRel,
				isDir:  ev.IsDir() || mv.isDir,
			}, now)
		}
	}

	if ev.IsDir() {
		d.watchAndScanNewDir(ctx, newRel, now)
		return nil
	}

	d.queueChange(newRel, false, false, now)

	return nil
}

// handleModifyCreateDelete processes create, close-write, attrib, and delete
// events into the coalescing map (watching and scanning newly created dirs).
func (d *Daemon) handleModifyCreateDelete(
	ctx context.Context,
	ev inotify.Event,
	relPath string,
	now time.Time,
) {

	isDir := ev.IsDir()
	if ev.Mask&inotify.MaskDelete != 0 {
		d.queueChange(relPath, isDir, true, now)
		return
	}

	if isDir && ev.Mask&inotify.MaskCreate != 0 {
		d.watchAndScanNewDir(ctx, relPath, now)
		return
	}

	if !isDir && (ev.Mask&(inotify.MaskCloseWrite|inotify.MaskAttrib|inotify.MaskCreate) != 0) {
		d.queueChange(relPath, false, false, now)
	}
}

// watchAndScanNewDir adds watches to relDir and any subdirectories already
// present, and immediately queues every existing file inside so files
// written before the watch existed are never missed.
func (d *Daemon) watchAndScanNewDir(ctx context.Context, relDir string, now time.Time) {

	d.walkSubtree(relDir, func(relPath string, isDir bool) {
		d.queueChange(relPath, isDir, false, now)
		if isDir {
			d.tree.addOne(ctx, relPath)
		}
	})

	d.syncStatusFromState(ctx, StateRunning)
}

// walkSubtree calls visit for relDir and for every folder and file below it
// that the exclude rules keep, visiting each folder before reading it.
func (d *Daemon) walkSubtree(relDir string, visit func(relPath string, isDir bool)) {

	scanner, err := walk.New(d.cfg.Source, &walk.Config{Excludes: d.matcher})
	if err != nil {
		return
	}

	queue := []string{relDir}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		visit(cur, true)

		res, scanErr := scanner.ScanDir(cur)
		if scanErr != nil {
			continue
		}

		for i := range res.Dirs {
			queue = append(queue, res.Dirs[i].RelPath)
		}

		for i := range res.Files {
			visit(res.Files[i].RelPath, false)
		}
	}
}

// queueChange inserts or updates a coalesced pending entry for relPath.
func (d *Daemon) queueChange(relPath string, isDir, isDelete bool, now time.Time) {

	if cur, exists := d.pending[relPath]; exists {
		cur.lastSeen = now
		cur.isDelete = isDelete
		cur.isDir = isDir
		cur.rescan = false
		return
	}

	d.pending[relPath] = &pendingChange{
		relPath:   relPath,
		firstSeen: now,
		lastSeen:  now,
		isDelete:  isDelete,
		isDir:     isDir,
	}
}

// queueRescan queues a check of relPath against its manifest record unless
// a change for relPath is already pending.
func (d *Daemon) queueRescan(relPath string, isDir bool, now time.Time) {

	if _, exists := d.pending[relPath]; exists {
		return
	}

	d.pending[relPath] = &pendingChange{
		relPath:   relPath,
		firstSeen: now,
		lastSeen:  now,
		isDir:     isDir,
		rescan:    true,
	}
}

// flushDueWork expires unpaired moves and applies coalesced changes whose
// quiet period or maximum delay has elapsed.
func (d *Daemon) flushDueWork(ctx context.Context, now time.Time) error {

	d.expireUnpairedMoves(now)

	due := d.collectDueChanges(now)
	for _, ch := range due {
		if ctx.Err() != nil {
			return fmt.Errorf("watch canceled: %w", ctx.Err())
		}

		if err := d.applyPendingChange(ctx, ch, now); err != nil {
			return err
		}
	}

	return nil
}

// expireUnpairedMoves turns IN_MOVED_FROM entries older than
// RenamePairWindow into pending local deletes unless a newer non-delete
// change already replaced the path.
func (d *Daemon) expireUnpairedMoves(now time.Time) {

	for cookie, mv := range d.moves {
		if now.Sub(mv.seenAt) >= d.cfg.RenamePairWindow {
			delete(d.moves, cookie)
			if cur, exists := d.pending[mv.oldRel]; exists && !cur.isDelete {
				continue
			}

			d.queueChange(mv.oldRel, mv.isDir, true, now)
		}
	}
}

// collectDueChanges pops coalesced changes ready for execution at now.
func (d *Daemon) collectDueChanges(now time.Time) []*pendingChange {

	var due []*pendingChange
	for rel, ch := range d.pending {
		if !ch.retryAfter.IsZero() && now.Before(ch.retryAfter) {
			continue
		}

		quietReady := now.Sub(ch.lastSeen) >= d.cfg.QuietPeriod
		maxDelayReady := now.Sub(ch.firstSeen) >= d.cfg.MaxDelay
		if quietReady || maxDelayReady {
			delete(d.pending, rel)
			due = append(due, ch)
		}
	}

	return due
}
