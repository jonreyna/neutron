package store

import (
	"errors"
	"os"
	"strings"
)

// mergeToTable stream-merges old and pending (sorted by key) into a new
// table file at tmpPath, dropping tombstones and any table records under a
// deleted subtree. Memory usage is constant in the size of old.
func mergeToTable(old *table, pending []pendingItem, subtrees map[string]struct{}, tmpPath string) error {

	tb, err := newTableBuild(tmpPath)
	if err != nil {
		return err
	}

	ts := newTableStream(old)
	pi := 0

	var encodeBuf []byte

	for ts.valid || pi < len(pending) {
		if err := mergeStep(tb, ts, pending, &pi, subtrees, &encodeBuf); err != nil {
			return errors.Join(err, tb.abort(), os.Remove(tmpPath))
		}
	}

	if ts.err != nil {
		return errors.Join(ts.err, tb.abort(), os.Remove(tmpPath))
	}

	if err := tb.finish(); err != nil {
		return errors.Join(err, os.Remove(tmpPath))
	}

	return nil
}

// mergeStep advances the smaller of ts and pending[*pi] and writes live
// entries into tb.
func mergeStep(
	tb *tableBuild,
	ts *tableStream,
	pending []pendingItem,
	pi *int,
	subtrees map[string]struct{},
	encodeBuf *[]byte,
) error {

	if !ts.valid {
		return writePending(tb, pending, pi, encodeBuf)
	}

	if *pi >= len(pending) {
		return writeTableEntry(tb, ts, subtrees)
	}

	cmp := strings.Compare(ts.key, pending[*pi].key)
	if cmp < 0 {
		return writeTableEntry(tb, ts, subtrees)
	}

	if cmp == 0 {
		ts.next()
	}

	return writePending(tb, pending, pi, encodeBuf)
}

// writeTableEntry copies the current entry of ts into tb unless its
// directory is covered by subtrees, then advances ts.
func writeTableEntry(tb *tableBuild, ts *tableStream, subtrees map[string]struct{}) error {

	key := ts.key
	val := ts.val
	ts.next()

	dir := keyDir(key)
	if subtreeSuppressed(dir, subtrees) {
		return nil
	}

	return tb.add(key, val)
}

// keyDir returns the directory prefix before the NUL separator in key.
func keyDir(key string) string {

	if dir, _, ok := strings.Cut(key, keySep); ok {
		return dir
	}

	return ""
}

// writePending encodes pending[*pi] into tb if it is not a tombstone, then
// increments *pi.
func writePending(tb *tableBuild, pending []pendingItem, pi *int, encodeBuf *[]byte) error {

	item := pending[*pi]
	*pi++

	if item.entry.deleted {
		return nil
	}

	buf, err := encodeRecord((*encodeBuf)[:0], &item.entry.rec)
	if err != nil {
		return err
	}

	*encodeBuf = buf

	return tb.add(item.key, buf)
}

// subtreeSuppressed reports whether dir or any ancestor directory is marked
// deleted in subtrees.
func subtreeSuppressed(dir string, subtrees map[string]struct{}) bool {

	if len(subtrees) == 0 || dir == "" {
		return false
	}

	cur := dir
	for {
		if _, ok := subtrees[cur]; ok {
			return true
		}

		idx := strings.LastIndexByte(cur, '/')
		if idx < 0 {
			return false
		}

		cur = cur[:idx]
	}
}
