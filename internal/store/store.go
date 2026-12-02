package store

import (
	"errors"
	"fmt"
	"hash/crc32"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Store is a log-structured manifest store backed by a sorted table file,
// an append-only CRC-32C journal, and atomic metadata files. It is safe for
// concurrent use.
type Store struct {
	// dir is the profile state directory path.
	dir string
	// crcTable is the shared Castagnoli CRC-32C table.
	crcTable *crc32.Table
	// maxJournalBytes triggers automatic compaction when the journal grows
	// to or past this byte size (default 64 MiB).
	maxJournalBytes int64
	// maxJournalOps triggers automatic compaction when pending journal ops
	// reach this count (default 250,000).
	maxJournalOps int
	// compactMu serializes compactions and multi-step mutations like
	// MoveSubtree.
	compactMu sync.Mutex
	// mu protects the in-memory store state below.
	mu sync.RWMutex
	// tbl is the current compacted table, or nil before the first compaction.
	tbl *table
	// mem holds uncompacted journal puts, deletes and subtree tombstones.
	mem *memJournal
	// journal owns the journal file and background fsync goroutine.
	journal *journalLog
	// journalBytes is the current byte length of the journal file.
	journalBytes int64
	// meta is the cached profile metadata from meta.json.
	meta Meta
	// writers is the cached writer registry from writers.json.
	writers []WriterInfo
	// dirty is the cached dirty remote node ID set from dirty.
	dirty map[string]struct{}
	// closed reports whether Close has been called.
	closed bool
}

// Store filenames and auto-compaction thresholds.
const (
	// tableFileName is the compacted sorted table filename.
	tableFileName = "table"
	// tableTmpName is the temporary compaction output filename.
	tableTmpName = "table.tmp"
	// journalFileName is the append-only journal filename.
	journalFileName = "journal"
	// defaultMaxJournalBytes is the default 64 MiB auto-compaction threshold.
	defaultMaxJournalBytes = 64 << 20
	// defaultMaxJournalOps is the default 250,000-record auto-compaction
	// threshold.
	defaultMaxJournalOps = 250_000
)

// ErrNotFound reports a manifest entry that does not exist.
var ErrNotFound = errors.New("not found")

// ErrClosed reports an operation attempted on a closed [Store].
var ErrClosed = errors.New("closed")

// Open opens or creates a manifest store in dir, removing any leftover
// interrupted compaction file, loading the table and metadata, replaying
// the journal (truncating any damaged tail), and starting the background
// journal writer goroutine.
func Open(dir string) (*Store, error) {

	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return nil, fmt.Errorf("create store dir: %w", err)
	}

	// An interrupted compaction leaves table.tmp alongside the intact old
	// table and full journal; remove the unfinished temp file before open.
	if err := os.Remove(filepath.Join(dir, tableTmpName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("remove leftover %s: %w", tableTmpName, err)
	}

	tbl, err := openTable(filepath.Join(dir, tableFileName))
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}

	side, err := loadSideFiles(dir)
	if err != nil {
		return nil, errors.Join(err, tbl.release())
	}

	crcTable := crc32.MakeTable(crc32.Castagnoli)
	mem := newMemJournal()

	jl, jBytes, err := openJournal(filepath.Join(dir, journalFileName), mem, crcTable)
	if err != nil {
		return nil, errors.Join(err, tbl.release())
	}

	return &Store{
		dir:             dir,
		crcTable:        crcTable,
		maxJournalBytes: defaultMaxJournalBytes,
		maxJournalOps:   defaultMaxJournalOps,
		tbl:             tbl,
		mem:             mem,
		journal:         jl,
		journalBytes:    jBytes,
		meta:            side.meta,
		writers:         side.writers,
		dirty:           side.dirty,
	}, nil
}

// Get returns the manifest record for (dir, name), or [ErrNotFound] if it
// does not exist.
func (s *Store) Get(dir, name string) (Record, error) {

	key, err := makeKey(dir, name)
	if err != nil {
		return Record{}, err
	}

	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()

		return Record{}, ErrClosed
	}

	if je, ok := s.mem.get(dir, name); ok {
		s.mu.RUnlock()

		if je.deleted {
			return Record{}, ErrNotFound
		}

		return je.rec, nil
	}

	if s.mem.isSubtreeDeleted(dir) {
		s.mu.RUnlock()

		return Record{}, ErrNotFound
	}

	tbl := s.tbl
	tbl.retain()
	s.mu.RUnlock()

	defer func() {
		//nolint:errcheck // release only closes an already-unlinked read-only fd
		_ = tbl.release()
	}()

	rec, found, err := tbl.get(key)
	if err != nil {
		return Record{}, err
	}

	if !found {
		return Record{}, ErrNotFound
	}

	return rec, nil
}

// Scan returns an iterator over the direct children of dir in ascending
// name order, merging the compacted table and pending journal entries.
func (s *Store) Scan(dir string) iter.Seq2[Entry, error] {

	return func(yield func(Entry, error) bool) {

		if err := validateDir(dir); err != nil {
			yield(Entry{}, err)

			return
		}

		entries, err := s.scanDirMerged(dir)
		if err != nil {
			yield(Entry{}, err)

			return
		}

		for i := range entries {
			if !yield(entries[i], nil) {
				return
			}
		}
	}
}

// All streams every live entry in the store in sorted key order, merging
// the compacted table block by block with a snapshot of the journal.
func (s *Store) All() iter.Seq2[Entry, error] {

	return func(yield func(Entry, error) bool) {

		s.mu.RLock()
		if s.closed {
			s.mu.RUnlock()
			yield(Entry{}, ErrClosed)

			return
		}

		pending := s.mem.sortedAll()
		subtrees := s.mem.cloneSubtrees()
		tbl := s.tbl
		tbl.retain()
		s.mu.RUnlock()

		defer func() {
			//nolint:errcheck // release only closes an already-unlinked read-only fd
			_ = tbl.release()
		}()

		streamAllMerged(tbl, pending, subtrees, yield)
	}
}

// Put writes or updates the manifest record for (dir, name).
func (s *Store) Put(dir, name string, rec *Record) error {

	if rec == nil {
		return fmt.Errorf("%w: nil record", ErrMalformed)
	}

	key, err := makeKey(dir, name)
	if err != nil {
		return err
	}

	frame, err := encodeJournalPut(key, rec, s.crcTable)
	if err != nil {
		return err
	}

	return s.applyMutation(frame, true, func() {
		s.mem.put(dir, name, rec)
	})
}

// Delete writes a tombstone removing the manifest record for (dir, name).
func (s *Store) Delete(dir, name string) error {

	key, err := makeKey(dir, name)
	if err != nil {
		return err
	}

	frame, err := encodeJournalDelete(opDelete, key, s.crcTable)
	if err != nil {
		return err
	}

	return s.applyMutation(frame, true, func() {
		s.mem.delete(dir, name)
	})
}

// DeleteSubtree deletes (dir, name) and every record under joinRel(dir, name).
func (s *Store) DeleteSubtree(dir, name string) error {

	key, err := makeKey(dir, name)
	if err != nil {
		return err
	}

	frame, err := encodeJournalDelete(opDeleteSubtree, key, s.crcTable)
	if err != nil {
		return err
	}

	return s.applyMutation(frame, true, func() {
		s.mem.deleteSubtree(dir, name)
	})
}

// MoveSubtree re-keys (oldDir, oldName) and all of its live descendants to
// (newDir, newName). It returns [ErrNotFound] if (oldDir, oldName) does not
// exist, and [ErrMalformed] if the destination lies inside the source
// subtree.
func (s *Store) MoveSubtree(oldDir, oldName, newDir, newName string) error {

	if _, err := makeKey(oldDir, oldName); err != nil {
		return err
	}

	if _, err := makeKey(newDir, newName); err != nil {
		return err
	}

	oldSub := joinRel(oldDir, oldName)
	newSub := joinRel(newDir, newName)

	if oldSub != newSub && inSubtree(newSub, oldSub) {
		return fmt.Errorf("%w: cannot move %q into its own subtree %q", ErrMalformed, oldSub, newSub)
	}

	needCompact, err := s.moveSubtreeLocked(oldDir, oldName, newDir, newName, oldSub, newSub)
	if err != nil {
		return err
	}

	if needCompact {
		return s.Compact()
	}

	return nil
}

// Flush waits until all queued journal mutations are written and fsynced.
func (s *Store) Flush() error {

	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()

		return ErrClosed
	}

	jl := s.journal
	s.mu.RUnlock()

	return jl.flush()
}

// Compact stream-merges the table and journal into table.tmp, fsyncs and
// renames it over table, fsyncs the directory, and truncates the journal.
func (s *Store) Compact() error {

	s.compactMu.Lock()
	defer s.compactMu.Unlock()

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrClosed
	}

	if s.mem.ops == 0 && s.journalBytes == 0 {
		return nil
	}

	if err := s.journal.flush(); err != nil {
		return err
	}

	tmpPath := filepath.Join(s.dir, tableTmpName)
	dstPath := filepath.Join(s.dir, tableFileName)

	pending := s.mem.sortedAll()
	if err := mergeToTable(s.tbl, pending, s.mem.subtrees, tmpPath); err != nil {
		return err
	}

	if err := os.Rename(tmpPath, dstPath); err != nil {
		return errors.Join(fmt.Errorf("rename table: %w", err), os.Remove(tmpPath))
	}

	if err := syncDir(s.dir); err != nil {
		return err
	}

	nextTable, err := openTable(dstPath)
	if err != nil {
		return err
	}

	nextJournal, err := s.journal.resetAfterCompact()
	if err != nil {
		return errors.Join(err, nextTable.release())
	}

	oldTable := s.tbl
	s.tbl = nextTable
	s.journal = nextJournal
	s.journalBytes = 0
	s.mem.reset()

	return oldTable.release()
}

// Check verifies the on-disk table (footer, index, every block CRC-32C, key
// ordering, and record decoding), every journal frame CRC-32C, and the
// metadata files.
func (s *Store) Check() error {

	if err := s.Flush(); err != nil {
		return err
	}

	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()

		return ErrClosed
	}

	tbl := s.tbl
	tbl.retain()
	dir := s.dir
	crcTable := s.crcTable
	s.mu.RUnlock()

	defer func() {
		//nolint:errcheck // release only closes an already-unlinked read-only fd
		_ = tbl.release()
	}()

	if err := tbl.check(); err != nil {
		return err
	}

	if err := checkJournalFile(filepath.Join(dir, journalFileName), crcTable); err != nil {
		return err
	}

	if _, err := loadSideFiles(dir); err != nil {
		return err
	}

	return nil
}

// Stats returns counts and sizes for the open store.
func (s *Store) Stats() Stats {

	s.mu.RLock()
	defer s.mu.RUnlock()

	st := Stats{
		JournalRecords: s.mem.ops,
		JournalBytes:   s.journalBytes,
		DirtyNodes:     len(s.dirty),
		Writers:        len(s.writers),
	}

	if s.tbl != nil {
		st.TableRecords = s.tbl.recordCount
		st.TableBlocks = len(s.tbl.index)
		st.TableBytes = s.tbl.size
	}

	return st
}

// Close flushes and fsyncs the journal, stops the background writer
// goroutine, and closes all open file handles.
func (s *Store) Close() error {

	s.compactMu.Lock()
	defer s.compactMu.Unlock()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()

		return nil
	}

	s.closed = true
	jl := s.journal
	tbl := s.tbl
	s.tbl = nil
	s.mu.Unlock()

	return errors.Join(jl.close(), tbl.release())
}

// scanDirMerged reads and merges table and journal records for one
// directory, returning them sorted by Name.
func (s *Store) scanDirMerged(dir string) ([]Entry, error) {

	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()

		return nil, ErrClosed
	}

	pending := s.mem.sortedDir(dir)
	suppressed := s.mem.isSubtreeDeleted(dir)
	tbl := s.tbl
	if !suppressed {
		tbl.retain()
	}

	s.mu.RUnlock()

	if suppressed {
		return livePendingEntries(pending), nil
	}

	defer func() {
		//nolint:errcheck // release only closes an already-unlinked read-only fd
		_ = tbl.release()
	}()

	tableEntries, err := tbl.scanDir(dir)
	if err != nil {
		return nil, err
	}

	return mergeDirEntries(tableEntries, pending), nil
}

// applyMutation appends frame to the journal, runs update under s.mu, and
// triggers automatic compaction if allowCompact is true and the journal
// threshold is exceeded.
func (s *Store) applyMutation(frame []byte, allowCompact bool, update func()) error {

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()

		return ErrClosed
	}

	if err := s.journal.append(frame); err != nil {
		s.mu.Unlock()

		return err
	}

	update()
	s.journalBytes += int64(len(frame))
	needCompact := allowCompact && (s.journalBytes >= s.maxJournalBytes || s.mem.ops >= s.maxJournalOps)
	s.mu.Unlock()

	if needCompact {
		return s.Compact()
	}

	return nil
}

// moveSubtreeLocked performs MoveSubtree under compactMu without triggering
// nested compaction, returning whether the journal now exceeds thresholds.
func (s *Store) moveSubtreeLocked(oldDir, oldName, newDir, newName, oldSub, newSub string) (bool, error) {

	s.compactMu.Lock()
	defer s.compactMu.Unlock()

	rootRec, err := s.Get(oldDir, oldName)
	if err != nil {
		return false, err
	}

	if oldSub == newSub {
		return false, nil
	}

	descendants, err := s.collectSubtree(oldSub)
	if err != nil {
		return false, err
	}

	if err := s.applyMove(oldDir, oldName, newDir, newName, oldSub, newSub, &rootRec, descendants); err != nil {
		return false, err
	}

	s.mu.RLock()
	needCompact := s.journalBytes >= s.maxJournalBytes || s.mem.ops >= s.maxJournalOps
	s.mu.RUnlock()

	return needCompact, nil
}

// collectSubtree collects all live entries whose Dir is inside subtree.
func (s *Store) collectSubtree(subtree string) ([]Entry, error) {

	var entries []Entry

	for e, err := range s.All() {
		if err != nil {
			return nil, err
		}

		if inSubtree(e.Dir, subtree) {
			entries = append(entries, e)
		}
	}

	return entries, nil
}

// applyMove emits the subtree deletes and re-keyed puts for MoveSubtree
// without triggering nested compaction.
func (s *Store) applyMove(
	oldDir, oldName, newDir, newName, oldSub, newSub string,
	rootRec *Record,
	descendants []Entry,
) error {

	if err := s.deleteSubtreeNoCompact(oldDir, oldName); err != nil {
		return err
	}

	if err := s.deleteSubtreeNoCompact(newDir, newName); err != nil {
		return err
	}

	if err := s.putNoCompact(newDir, newName, rootRec); err != nil {
		return err
	}

	for i := range descendants {
		e := &descendants[i]
		targetDir := newSub + strings.TrimPrefix(e.Dir, oldSub)
		if err := s.putNoCompact(targetDir, e.Name, &e.Record); err != nil {
			return err
		}
	}

	return nil
}

// putNoCompact writes a Put without triggering auto-compaction.
func (s *Store) putNoCompact(dir, name string, rec *Record) error {

	key, err := makeKey(dir, name)
	if err != nil {
		return err
	}

	frame, err := encodeJournalPut(key, rec, s.crcTable)
	if err != nil {
		return err
	}

	return s.applyMutation(frame, false, func() {
		s.mem.put(dir, name, rec)
	})
}

// deleteSubtreeNoCompact writes a DeleteSubtree without triggering
// auto-compaction.
func (s *Store) deleteSubtreeNoCompact(dir, name string) error {

	key, err := makeKey(dir, name)
	if err != nil {
		return err
	}

	frame, err := encodeJournalDelete(opDeleteSubtree, key, s.crcTable)
	if err != nil {
		return err
	}

	return s.applyMutation(frame, false, func() {
		s.mem.deleteSubtree(dir, name)
	})
}

// loadSideFiles loads meta.json, writers.json and dirty from dir.
func loadSideFiles(dir string) (sideFiles, error) {

	meta, err := loadMeta(dir)
	if err != nil {
		return sideFiles{}, err
	}

	writers, err := loadWriters(dir)
	if err != nil {
		return sideFiles{}, err
	}

	dirty, err := loadDirty(dir)
	if err != nil {
		return sideFiles{}, err
	}

	return sideFiles{meta: meta, writers: writers, dirty: dirty}, nil
}

// livePendingEntries converts non-deleted pendingItems into Entries.
func livePendingEntries(pending []pendingItem) []Entry {

	out := make([]Entry, 0, len(pending))
	for i := range pending {
		out = appendLivePending(out, &pending[i])
	}

	return out
}

// appendLivePending appends p to out if p is not a tombstone.
func appendLivePending(out []Entry, p *pendingItem) []Entry {

	if p.entry.deleted {
		return out
	}

	return append(out, Entry{Dir: p.dir, Name: p.name, Record: p.entry.rec})
}

// mergeDirEntries merges sorted tableEntries and pending journal entries
// for the same directory.
func mergeDirEntries(tableEntries []Entry, pending []pendingItem) []Entry {

	if len(pending) == 0 {
		return tableEntries
	}

	out := make([]Entry, 0, len(tableEntries)+len(pending))
	ti, pi := 0, 0

	for ti < len(tableEntries) && pi < len(pending) {
		cmp := strings.Compare(tableEntries[ti].Name, pending[pi].name)
		if cmp < 0 {
			out = append(out, tableEntries[ti])
			ti++

			continue
		}

		if cmp == 0 {
			ti++
		}

		out = appendLivePending(out, &pending[pi])
		pi++
	}

	out = append(out, tableEntries[ti:]...)
	for ; pi < len(pending); pi++ {
		out = appendLivePending(out, &pending[pi])
	}

	return out
}

// streamAllMerged merges a tableStream and sorted pending slice, calling
// yield for every live entry.
func streamAllMerged(
	tbl *table,
	pending []pendingItem,
	subtrees map[string]struct{},
	yield func(Entry, error) bool,
) {

	ts := newTableStream(tbl)
	pi := 0

	for ts.valid || pi < len(pending) {
		entry, ok, err := nextMergedEntry(ts, pending, &pi, subtrees)
		if err != nil {
			yield(Entry{}, err)

			return
		}

		if ok && !yield(entry, nil) {
			return
		}
	}

	if ts.err != nil {
		yield(Entry{}, ts.err)
	}
}

// nextMergedEntry returns the next live merged Entry (ok=false when a
// tombstone or suppressed entry is skipped).
func nextMergedEntry(
	ts *tableStream,
	pending []pendingItem,
	pi *int,
	subtrees map[string]struct{},
) (Entry, bool, error) {

	if !ts.valid {
		item := &pending[*pi]
		*pi++

		if item.entry.deleted {
			return Entry{}, false, nil
		}

		return Entry{Dir: item.dir, Name: item.name, Record: item.entry.rec}, true, nil
	}

	if *pi >= len(pending) || ts.key < pending[*pi].key {
		return consumeTableEntry(ts, subtrees)
	}

	if ts.key == pending[*pi].key {
		ts.next()
	}

	item := &pending[*pi]
	*pi++

	if item.entry.deleted {
		return Entry{}, false, nil
	}

	return Entry{Dir: item.dir, Name: item.name, Record: item.entry.rec}, true, nil
}

// consumeTableEntry decodes the current entry of ts unless suppressed by
// subtrees, and advances ts.
func consumeTableEntry(ts *tableStream, subtrees map[string]struct{}) (Entry, bool, error) {

	key := ts.key
	val := ts.val
	ts.next()

	kp, err := splitKey(key)
	if err != nil {
		return Entry{}, false, err
	}

	if subtreeSuppressed(kp.dir, subtrees) {
		return Entry{}, false, nil
	}

	rec, err := decodeRecord(val)
	if err != nil {
		return Entry{}, false, err
	}

	return Entry{Dir: kp.dir, Name: kp.name, Record: rec}, true, nil
}

// checkJournalFile verifies every CRC-32C frame and payload in path without
// modifying the file.
func checkJournalFile(path string, crcTable *crc32.Table) error {

	//nolint:gosec // G304: path is the journal file inside the opened store directory
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}

		return fmt.Errorf("open journal for check: %w", err)
	}

	verifyErr := verifyJournal(f, crcTable)
	closeErr := f.Close()

	return errors.Join(verifyErr, closeErr)
}
