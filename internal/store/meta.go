package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// Meta holds profile-level sync state stored atomically in meta.json.
type Meta struct {
	// SchemaVersion identifies the on-disk store schema version.
	SchemaVersion int `json:"schema_version"`
	// VolumeID is the Proton Drive volume ID for this profile.
	VolumeID string `json:"volume_id"`
	// DestRootID is the remote node ID of the destination root folder.
	DestRootID string `json:"dest_root_id"`
	// EventCursor is the last Drive event cursor applied to the dirty set.
	EventCursor string `json:"event_cursor"`
	// LastRun is the UTC timestamp of the last completed sync run.
	LastRun time.Time `json:"last_run"`
}

// Metadata schema and file constants.
const (
	// SchemaVersion is the current on-disk store schema version.
	SchemaVersion = 1
	// metaFileName is the filename of the profile metadata JSON file.
	metaFileName = "meta.json"
)

// loadMeta reads dir/meta.json, returning a default Meta with SchemaVersion
// set if the file does not exist yet.
func loadMeta(dir string) (Meta, error) {

	path := filepath.Join(dir, metaFileName)

	//nolint:gosec // G304: path is meta.json inside the opened store directory
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Meta{SchemaVersion: SchemaVersion}, nil
		}

		return Meta{}, fmt.Errorf("read %s: %w", metaFileName, err)
	}

	var m Meta
	if err := json.Unmarshal(data, &m); err != nil {
		return Meta{}, fmt.Errorf("%w: %s: %w", ErrCorrupt, metaFileName, err)
	}

	if m.SchemaVersion == 0 {
		m.SchemaVersion = SchemaVersion
	}

	if m.SchemaVersion != SchemaVersion {
		return Meta{}, fmt.Errorf("%w: unsupported schema version %d", ErrCorrupt, m.SchemaVersion)
	}

	return m, nil
}

// saveMeta marshals m and writes it atomically to dir/meta.json.
func saveMeta(dir string, m *Meta) error {

	cp := *m
	if cp.SchemaVersion == 0 {
		cp.SchemaVersion = SchemaVersion
	}

	if !cp.LastRun.IsZero() {
		cp.LastRun = cp.LastRun.UTC()
	}

	data, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s: %w", metaFileName, err)
	}

	data = append(data, '\n')

	return writeFileAtomic(dir, metaFileName, data)
}

// Meta returns a copy of the profile's metadata.
func (s *Store) Meta() Meta {

	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.meta
}

// SetMeta saves m atomically to meta.json and updates the in-memory copy.
func (s *Store) SetMeta(m *Meta) error {

	if m == nil {
		return fmt.Errorf("%w: nil meta", ErrMalformed)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrClosed
	}

	cp := *m
	if cp.SchemaVersion == 0 {
		cp.SchemaVersion = SchemaVersion
	}

	if cp.SchemaVersion != SchemaVersion {
		return fmt.Errorf("%w: schema version %d", ErrMalformed, cp.SchemaVersion)
	}

	if err := saveMeta(s.dir, &cp); err != nil {
		return err
	}

	s.meta = cp

	return nil
}
