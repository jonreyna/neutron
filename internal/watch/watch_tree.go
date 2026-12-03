package watch

import (
	"context"
	"fmt"
	"log/slog"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/jonreyna/neutron/internal/filter"
	"github.com/jonreyna/neutron/internal/walk"
)

// watchTree tracks active Linux inotify watch descriptors mapped to
// slash-separated relative directory paths under the watched source root.
type watchTree struct {
	// source is the absolute local root path.
	source string
	// watcher registers kernel inotify watches.
	watcher WatcherInterface
	// matcher filters out excluded paths and directories.
	matcher *filter.Matcher
	// maxWatches caps total watched directories; <= 0 means unlimited.
	maxWatches int
	// logger logs watch-limit warnings.
	logger *slog.Logger
	// wdToRel maps watch descriptor to slash-separated relative dir path.
	wdToRel map[int32]string
	// relToWD maps slash-separated relative dir path to watch descriptor.
	relToWD map[string]int32
	// unwatched lists subtrees skipped due to reaching maxWatches.
	unwatched []string
}

// newWatchTree constructs an empty watchTree bounded by maxWatches.
func newWatchTree(
	source string,
	watcher WatcherInterface,
	matcher *filter.Matcher,
	maxWatches int,
	logger *slog.Logger,
) *watchTree {

	return &watchTree{
		source:     source,
		watcher:    watcher,
		matcher:    matcher,
		maxWatches: maxWatches,
		logger:     logger,
		wdToRel:    make(map[int32]string),
		relToWD:    make(map[string]int32),
	}
}

// watchAll recursively scans source via walk.Scanner and adds inotify
// watches to included directories up to maxWatches.
func (wt *watchTree) watchAll(ctx context.Context) error {

	scanner, err := walk.New(wt.source, &walk.Config{Excludes: wt.matcher})
	if err != nil {
		return fmt.Errorf("create watch tree scanner: %w", err)
	}

	wt.unwatched = nil
	queue := []string{""}

	for len(queue) > 0 {
		relDir := queue[0]
		queue = queue[1:]

		if !wt.addOne(ctx, relDir) {
			continue
		}

		res, scanErr := scanner.ScanDir(relDir)
		if scanErr != nil {
			continue
		}

		for i := range res.Dirs {
			queue = append(queue, res.Dirs[i].RelPath)
		}
	}

	return nil
}

// addOne adds an inotify watch for relDir if not already watched and within
// maxWatches. It returns false if the watch limit was reached or adding
// failed.
func (wt *watchTree) addOne(ctx context.Context, relDir string) bool {

	if _, exists := wt.relToWD[relDir]; exists {
		return true
	}

	if wt.maxWatches > 0 && len(wt.relToWD) >= wt.maxWatches {
		wt.recordUnwatched(ctx, relDir)
		return false
	}

	absDir := wt.source
	if relDir != "" {
		absDir = filepath.Join(wt.source, filepath.FromSlash(relDir))
	}

	wd, err := wt.watcher.AddWatch(absDir)
	if err != nil {
		wt.recordUnwatched(ctx, relDir)
		return false
	}

	wt.wdToRel[wd] = relDir
	wt.relToWD[relDir] = wd

	return true
}

// recordUnwatched logs and remembers a subtree left to periodic reconcile.
func (wt *watchTree) recordUnwatched(ctx context.Context, relDir string) {

	label := relDir
	if label == "" {
		label = "."
	}

	if slices.Contains(wt.unwatched, label) {
		return
	}

	wt.unwatched = append(wt.unwatched, label)
	wt.logger.WarnContext(
		ctx,
		"reached inotify watch limit; left subtree to periodic reconcile (raise /proc/sys/fs/inotify/max_user_watches)",
		slog.String(logKeyPath, label),
		slog.Int(logKeyWatchedDirs, len(wt.relToWD)),
	)
}

// pathForWD resolves watch descriptor wd to its current relative dir path.
func (wt *watchTree) pathForWD(wd int32) (string, bool) {
	rel, ok := wt.wdToRel[wd]
	return rel, ok
}

// removeWD removes a watch descriptor mapping after IN_IGNORED or deletion.
func (wt *watchTree) removeWD(wd int32) {

	rel, ok := wt.wdToRel[wd]
	if !ok {
		return
	}

	delete(wt.wdToRel, wd)
	if cur, exists := wt.relToWD[rel]; exists && cur == wd {
		delete(wt.relToWD, rel)
	}
}

// rekeySubtree updates watch path mappings when directory oldRel is moved or
// renamed to newRel in place (kernel watch descriptors stay valid across
// rename).
func (wt *watchTree) rekeySubtree(oldRel, newRel string) {

	oldPrefix := oldRel + "/"
	type update struct {
		wd     int32
		oldKey string
		newKey string
	}

	var updates []update
	for rel, wd := range wt.relToWD {
		if rel == oldRel {
			updates = append(updates, update{wd: wd, oldKey: rel, newKey: newRel})
			continue
		}

		if rest, ok := strings.CutPrefix(rel, oldPrefix); ok {
			updates = append(updates, update{wd: wd, oldKey: rel, newKey: path.Join(newRel, rest)})
		}
	}

	for _, u := range updates {
		delete(wt.relToWD, u.oldKey)
		wt.relToWD[u.newKey] = u.wd
		wt.wdToRel[u.wd] = u.newKey
	}
}

// watchedCount returns the number of currently watched directories.
func (wt *watchTree) watchedCount() int { return len(wt.relToWD) }

// unwatchedSubtrees returns a sorted copy of unwatched subtree paths.
func (wt *watchTree) unwatchedSubtrees() []string {

	out := slices.Clone(wt.unwatched)
	slices.Sort(out)

	return out
}
