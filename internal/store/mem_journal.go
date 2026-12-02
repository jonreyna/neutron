package store

import (
	"maps"
	"slices"
	"strings"
)

// memJournal holds uncompacted journal mutations in memory as a two-level
// map (dir -> name -> journalEntry) plus subtree tombstones keyed by
// relative directory path.
type memJournal struct {
	// pending maps relative directory to entry name to the latest mutation.
	pending map[string]map[string]journalEntry
	// subtrees tracks directories whose table entries are suppressed by a
	// DeleteSubtree; any newer Put into those directories lives in pending.
	subtrees map[string]struct{}
	// ops counts the number of journal operations since the last compaction.
	ops int
}

// newMemJournal returns an initialized empty memJournal.
func newMemJournal() *memJournal {

	return &memJournal{
		pending:  make(map[string]map[string]journalEntry),
		subtrees: make(map[string]struct{}),
	}
}

// put records a live Record for (dir, name).
func (m *memJournal) put(dir, name string, rec *Record) {

	m.ops++

	dirMap := m.pending[dir]
	if dirMap == nil {
		dirMap = make(map[string]journalEntry)
		m.pending[dir] = dirMap
	}

	dirMap[name] = journalEntry{rec: *rec}
}

// delete records a single-key tombstone for (dir, name).
func (m *memJournal) delete(dir, name string) {

	m.ops++

	dirMap := m.pending[dir]
	if dirMap == nil {
		dirMap = make(map[string]journalEntry)
		m.pending[dir] = dirMap
	}

	dirMap[name] = journalEntry{deleted: true}
}

// deleteSubtree marks (dir, name) deleted and records a subtree tombstone
// covering joinRel(dir, name) and every descendant directory, dropping any
// older in-memory pending entries under that subtree.
func (m *memJournal) deleteSubtree(dir, name string) {

	m.ops++

	dirMap := m.pending[dir]
	if dirMap == nil {
		dirMap = make(map[string]journalEntry)
		m.pending[dir] = dirMap
	}

	dirMap[name] = journalEntry{deleted: true}

	sub := joinRel(dir, name)
	m.subtrees[sub] = struct{}{}

	for d := range m.pending {
		if inSubtree(d, sub) {
			delete(m.pending, d)
		}
	}
}

// get returns the pending journalEntry for (dir, name), if present.
func (m *memJournal) get(dir, name string) (journalEntry, bool) {

	dirMap := m.pending[dir]
	if dirMap == nil {
		return journalEntry{}, false
	}

	e, ok := dirMap[name]

	return e, ok
}

// isSubtreeDeleted reports whether any subtree tombstone suppresses table
// entries inside dir.
func (m *memJournal) isSubtreeDeleted(dir string) bool {
	return subtreeSuppressed(dir, m.subtrees)
}

// sortedDir returns all pending entries for dir sorted by name.
func (m *memJournal) sortedDir(dir string) []pendingItem {

	dirMap := m.pending[dir]
	if len(dirMap) == 0 {
		return nil
	}

	items := make([]pendingItem, 0, len(dirMap))
	for name, entry := range dirMap {
		items = append(items, pendingItem{
			key:   dir + keySep + name,
			dir:   dir,
			name:  name,
			entry: entry,
		})
	}

	slices.SortFunc(items, func(a, b pendingItem) int {
		return strings.Compare(a.name, b.name)
	})

	return items
}

// sortedAll returns every pending entry across all directories sorted by
// encoded key.
func (m *memJournal) sortedAll() []pendingItem {

	total := 0
	for _, dirMap := range m.pending {
		total += len(dirMap)
	}

	items := make([]pendingItem, 0, total)
	for dir, dirMap := range m.pending {
		for name, entry := range dirMap {
			items = append(items, pendingItem{
				key:   dir + keySep + name,
				dir:   dir,
				name:  name,
				entry: entry,
			})
		}
	}

	slices.SortFunc(items, func(a, b pendingItem) int {
		return strings.Compare(a.key, b.key)
	})

	return items
}

// cloneSubtrees returns a shallow copy of the subtree tombstones set for
// lock-free streaming scans.
func (m *memJournal) cloneSubtrees() map[string]struct{} {

	if len(m.subtrees) == 0 {
		return nil
	}

	cp := make(map[string]struct{}, len(m.subtrees))
	maps.Copy(cp, m.subtrees)

	return cp
}

// reset clears all pending entries and subtree tombstones after compaction.
func (m *memJournal) reset() {

	clear(m.pending)
	clear(m.subtrees)
	m.ops = 0
}
