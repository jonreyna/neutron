package watch

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Status describes the live or last-known state of a profile's watch daemon,
// persisted atomically to <StateDir>/status.json for "neutron status".
type Status struct {
	// Profile is the profile name.
	Profile string `json:"profile"`
	// PID is the OS process ID of the watch daemon.
	PID int `json:"pid"`
	// State is "running" while active or "stopped" after clean shutdown.
	State string `json:"state"`
	// Source is the local watched root directory.
	Source string `json:"source"`
	// Dest is the remote Proton Drive destination path.
	Dest string `json:"dest"`
	// StartedAt is when the watch daemon started in UTC.
	StartedAt time.Time `json:"started_at"`
	// UpdatedAt is when this status snapshot was last written in UTC.
	UpdatedAt time.Time `json:"updated_at"`
	// LastReconcile is when the last full reconcile completed in UTC.
	LastReconcile time.Time `json:"last_reconcile"`
	// WatchedDirs is the count of directories with active inotify watches.
	WatchedDirs int `json:"watched_dirs"`
	// UnwatchedSubtrees lists relative paths left to periodic reconcile due
	// to the inotify watch limit.
	UnwatchedSubtrees []string `json:"unwatched_subtrees,omitempty"`
	// DeletesPaused reports whether the sliding --max-delete cap paused
	// remote deletions.
	DeletesPaused bool `json:"deletes_paused"`
	// PausedDeletes lists relative paths whose remote deletions were paused.
	PausedDeletes []string `json:"paused_deletes,omitempty"`
	// Uploads counts incremental watch-driven uploads and revisions.
	Uploads int64 `json:"uploads"`
	// Moves counts watch-driven remote node moves and renames.
	Moves int64 `json:"moves"`
	// Deletes counts watch-driven remote trash operations.
	Deletes int64 `json:"deletes"`
	// Reconciles counts full reconcile passes completed (including startup).
	Reconciles int64 `json:"reconciles"`
}

const (
	// statusFileName is the filename under StateDir holding daemon status.
	statusFileName = "status.json"
	// statusFilePerm is the owner-only permission mode for status.json.
	statusFilePerm = 0o600
	// StateStarting indicates a watch daemon still running its first
	// reconcile or adding its watches. Changes made now may be missed
	// until the next reconcile.
	StateStarting = "starting"
	// StateRunning indicates an active watch daemon whose watches are in
	// place.
	StateRunning = "running"
	// StateStopped indicates a cleanly stopped watch daemon.
	StateStopped = "stopped"
)

// StatusPath returns the path to status.json inside stateDir.
func StatusPath(stateDir string) string {
	return filepath.Join(stateDir, statusFileName)
}

// ReadStatus reads and decodes status.json from stateDir.
func ReadStatus(stateDir string) (Status, error) {

	p := StatusPath(stateDir)
	//nolint:gosec // G304: p is status.json inside the profile state dir
	raw, err := os.ReadFile(p)
	if err != nil {
		return Status{}, fmt.Errorf("read watch status %s: %w", p, err)
	}

	var s Status
	if err := json.Unmarshal(raw, &s); err != nil {
		return Status{}, fmt.Errorf("decode watch status %s: %w", p, err)
	}

	return s, nil
}

// WriteStatus atomically writes s to <stateDir>/status.json.
func WriteStatus(stateDir string, s *Status) error {

	if stateDir == "" {
		return nil
	}

	cp := *s
	cp.UpdatedAt = time.Now().UTC()

	raw, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return fmt.Errorf("encode watch status: %w", err)
	}

	raw = append(raw, '\n')

	target := StatusPath(stateDir)
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, raw, statusFilePerm); err != nil {
		return fmt.Errorf("write temp watch status: %w", err)
	}

	if err := os.Rename(tmp, target); err != nil {
		return fmt.Errorf("rename watch status: %w", err)
	}

	return nil
}
