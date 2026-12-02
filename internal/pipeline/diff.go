package pipeline

import (
	"slices"
	"strings"

	"github.com/jonreyna/neutron/internal/store"
	"github.com/jonreyna/neutron/internal/walk"
)

// compareDir merges sorted local directory entries from res against sorted
// manifest records stored in one linear pass.
func compareDir(res *walk.DirResult, stored []store.Entry) dirDiff {

	diff := dirDiff{
		dirs:  make([]matchedDir, 0, len(res.Dirs)),
		files: make([]matchedFile, 0, len(res.Files)),
	}

	var cur mergeCursor
	for cur.di < len(res.Dirs) || cur.fi < len(res.Files) || cur.si < len(stored) {
		mergeNextName(res, stored, &cur, &diff)
	}

	return diff
}

// mergeNextName advances whichever sorted cursors match the lowest remaining
// entry name and appends matched dirs, files, or missing-local records to
// diff.
func mergeNextName(res *walk.DirResult, stored []store.Entry, cur *mergeCursor, diff *dirDiff) {

	name := nextLowestName(res.Dirs, res.Files, stored, cur)
	hasDir := cur.di < len(res.Dirs) && res.Dirs[cur.di].Name == name
	hasFile := cur.fi < len(res.Files) && res.Files[cur.fi].Name == name

	var recEntry *store.Entry
	if cur.si < len(stored) && stored[cur.si].Name == name {
		recEntry = &stored[cur.si]
	}

	if hasDir {
		diff.dirs = append(diff.dirs, matchDirEntry(&res.Dirs[cur.di], recEntry))
		cur.di++
	}

	if hasFile {
		diff.files = append(diff.files, matchFileEntry(&res.Files[cur.fi], recEntry))
		cur.fi++
	}

	if recEntry != nil {
		if !hasDir && !hasFile {
			classifyMissingLocal(res, recEntry, diff)
		}

		cur.si++
	}
}

// matchDirEntry pairs a local directory entry with a matching KindDir record.
func matchDirEntry(entry *walk.Entry, recEntry *store.Entry) matchedDir {

	md := matchedDir{entry: *entry}
	if recEntry != nil && recEntry.Record.Kind == store.KindDir {
		md.hasRecord = true
		md.record = recEntry.Record
	}

	return md
}

// matchFileEntry pairs a local file entry with a matching KindFile record.
func matchFileEntry(entry *walk.Entry, recEntry *store.Entry) matchedFile {

	mf := matchedFile{entry: *entry}
	if recEntry != nil && recEntry.Record.Kind == store.KindFile {
		mf.hasRecord = true
		mf.record = recEntry.Record
	}

	return mf
}

// nextLowestName returns the lexicographically smallest current entry name
// across dirs, files, and stored.
func nextLowestName(dirs, files []walk.Entry, stored []store.Entry, cur *mergeCursor) string {

	best := ""
	set := false

	if cur.di < len(dirs) {
		best = dirs[cur.di].Name
		set = true
	}

	if cur.fi < len(files) && (!set || files[cur.fi].Name < best) {
		best = files[cur.fi].Name
		set = true
	}

	if cur.si < len(stored) && (!set || stored[cur.si].Name < best) {
		best = stored[cur.si].Name
	}

	return best
}

// classifyMissingLocal checks whether a tracked record absent from local
// Dirs/Files is now excluded (not deleted) or truly deleted locally.
func classifyMissingLocal(res *walk.DirResult, entry *store.Entry, diff *dirDiff) {

	if hasExcludedName(res.Excluded, entry.Name) {
		diff.nowExcluded++
		return
	}

	if hasSkippedName(res.Skipped, entry.Name) {
		return
	}

	diff.deleted = append(diff.deleted, *entry)
}

// hasExcludedName reports whether name appears in sorted excluded entries.
func hasExcludedName(excluded []walk.ExcludedEntry, name string) bool {

	_, found := slices.BinarySearchFunc(excluded, name, func(e walk.ExcludedEntry, target string) int {
		return strings.Compare(e.Name, target)
	})

	return found
}

// hasSkippedName reports whether name appears in sorted skipped entries.
func hasSkippedName(skipped []walk.SkippedEntry, name string) bool {

	_, found := slices.BinarySearchFunc(skipped, name, func(e walk.SkippedEntry, target string) int {
		return strings.Compare(e.Name, target)
	})

	return found
}
