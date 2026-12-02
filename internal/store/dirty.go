package store

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// dirtyFileName is the filename holding sorted dirty remote node IDs.
const dirtyFileName = "dirty"

// loadDirty reads the dirty node ID set from dir/dirty, returning an empty
// map if the file does not exist yet.
func loadDirty(dir string) (map[string]struct{}, error) {

	path := filepath.Join(dir, dirtyFileName)

	//nolint:gosec // G304: path is dirty inside the opened store directory
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return make(map[string]struct{}), nil
		}

		return nil, fmt.Errorf("read %s: %w", dirtyFileName, err)
	}

	out := make(map[string]struct{})
	for line := range strings.SplitSeq(string(data), "\n") {
		if line != "" {
			out[line] = struct{}{}
		}
	}

	return out, nil
}

// saveDirty writes the dirty node IDs in sorted order atomically to
// dir/dirty.
func saveDirty(dir string, dirty map[string]struct{}) error {

	ids := sortedDirty(dirty)

	var buf strings.Builder
	for _, id := range ids {
		buf.WriteString(id)
		buf.WriteByte('\n')
	}

	return writeFileAtomic(dir, dirtyFileName, []byte(buf.String()))
}

// sortedDirty returns the keys of dirty in ascending lexical order.
func sortedDirty(dirty map[string]struct{}) []string {

	ids := make([]string, 0, len(dirty))
	for id := range dirty {
		ids = append(ids, id)
	}

	slices.Sort(ids)

	return ids
}

// Dirty returns a sorted copy of all node IDs currently in the dirty set.
func (s *Store) Dirty() []string {

	s.mu.RLock()
	defer s.mu.RUnlock()

	return sortedDirty(s.dirty)
}

// IsDirty reports whether nodeID is currently in the dirty set.
func (s *Store) IsDirty(nodeID string) bool {

	s.mu.RLock()
	defer s.mu.RUnlock()

	_, ok := s.dirty[nodeID]

	return ok
}

// AddDirty adds one or more remote node IDs to the dirty set and writes the
// dirty file atomically.
func (s *Store) AddDirty(nodeIDs ...string) error {

	for _, id := range nodeIDs {
		if id == "" || strings.ContainsAny(id, "\r\n") {
			return fmt.Errorf("%w: dirty node ID %q", ErrMalformed, id)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrClosed
	}

	changed := false
	for _, id := range nodeIDs {
		if _, exists := s.dirty[id]; !exists {
			s.dirty[id] = struct{}{}
			changed = true
		}
	}

	if !changed {
		return nil
	}

	return saveDirty(s.dir, s.dirty)
}

// ClearDirty removes one or more node IDs from the dirty set and writes the
// dirty file atomically.
func (s *Store) ClearDirty(nodeIDs ...string) error {

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrClosed
	}

	changed := false
	for _, id := range nodeIDs {
		if _, exists := s.dirty[id]; exists {
			delete(s.dirty, id)
			changed = true
		}
	}

	if !changed {
		return nil
	}

	return saveDirty(s.dir, s.dirty)
}

// ResetDirty empties the dirty set and writes the empty dirty file
// atomically.
func (s *Store) ResetDirty() error {

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrClosed
	}

	if len(s.dirty) == 0 {
		return nil
	}

	clear(s.dirty)

	return saveDirty(s.dir, s.dirty)
}
