package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
)

// WriterInfo identifies a tool build and crypto writer format that produced
// uploads in this profile. Records reference it by its 1-based ID.
type WriterInfo struct {
	// ID is the 1-based writer index stored in [Record.WriterID].
	ID uint32 `json:"id"`
	// Tool is the tool version and git revision from debug.ReadBuildInfo.
	Tool string `json:"tool"`
	// Model is the crypto model identifier.
	Model string `json:"model"`
	// Format is the monotonic writer format version within Model.
	Format int `json:"format"`
	// External is true for files adopted from another client rather than
	// uploaded by neutron.
	External bool `json:"external,omitempty"`
}

// writersFileName is the filename holding the JSON array of writers.
const writersFileName = "writers.json"

// matches reports whether w and other describe the same writer provenance
// (ignoring ID).
func (w WriterInfo) matches(other WriterInfo) bool {
	return w.Tool == other.Tool && w.Model == other.Model && w.Format == other.Format && w.External == other.External
}

// loadWriters reads dir/writers.json, returning nil if it does not exist.
func loadWriters(dir string) ([]WriterInfo, error) {

	path := filepath.Join(dir, writersFileName)

	//nolint:gosec // G304: path is writers.json inside the opened store directory
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}

		return nil, fmt.Errorf("read %s: %w", writersFileName, err)
	}

	var writers []WriterInfo
	if err := json.Unmarshal(data, &writers); err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrCorrupt, writersFileName, err)
	}

	for i, w := range writers {
		if uint64(w.ID) != uint64(i+1) {
			return nil, fmt.Errorf("%w: %s ID %d at index %d", ErrCorrupt, writersFileName, w.ID, i)
		}
	}

	return writers, nil
}

// saveWriters marshals writers and writes it atomically to dir/writers.json.
func saveWriters(dir string, writers []WriterInfo) error {

	data, err := json.MarshalIndent(writers, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s: %w", writersFileName, err)
	}

	data = append(data, '\n')

	return writeFileAtomic(dir, writersFileName, data)
}

// Writers returns a copy of all registered upload writers in ID order.
func (s *Store) Writers() []WriterInfo {

	s.mu.RLock()
	defer s.mu.RUnlock()

	return slices.Clone(s.writers)
}

// RegisterWriter returns the 1-based ID for w, appending w to writers.json
// atomically if an equivalent writer is not already registered.
func (s *Store) RegisterWriter(w WriterInfo) (uint32, error) {

	if !w.External && (w.Tool == "" || w.Model == "" || w.Format < 0) {
		return 0, fmt.Errorf("%w: incomplete writer provenance", ErrMalformed)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return 0, ErrClosed
	}

	for _, existing := range s.writers {
		if existing.matches(w) {
			return existing.ID, nil
		}
	}

	nextID := uint32(len(s.writers) + 1) //nolint:gosec // G115: writer count is tiny
	w.ID = nextID
	updated := append(slices.Clone(s.writers), w)

	if err := saveWriters(s.dir, updated); err != nil {
		return 0, err
	}

	s.writers = updated

	return nextID, nil
}
