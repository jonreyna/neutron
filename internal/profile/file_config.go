package profile

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// FileConfig holds optional per-profile default flags loaded from
// $XDG_CONFIG_HOME/neutron/profiles/<name>.json. Command-line flags override
// any values set here.
type FileConfig struct {
	// Source is the default local directory to sync.
	Source string `json:"source,omitempty"`
	// Dest is the default remote Proton Drive destination path.
	Dest string `json:"dest,omitempty"`
	// Excludes lists default exclude glob patterns.
	Excludes []string `json:"excludes,omitempty"`
	// ExcludeFrom is an optional default exclude-patterns file path.
	ExcludeFrom string `json:"exclude_from,omitempty"`
	// OnChange selects default changed-file policy ("revision" or "skip").
	OnChange string `json:"on_change,omitempty"`
	// OnConflict selects default conflict policy ("skip" or "revision").
	OnConflict string `json:"on_conflict,omitempty"`
	// Delete moves locally deleted items to Proton Drive trash by default.
	Delete bool `json:"delete,omitempty"`
	// MaxDelete overrides the default 100-item delete abort cap.
	MaxDelete int `json:"max_delete,omitempty"`
	// ConcurrencyFolders overrides the default folder worker count.
	ConcurrencyFolders int `json:"concurrency_folders,omitempty"`
	// ConcurrencyFiles overrides the default file worker count.
	ConcurrencyFiles int `json:"concurrency_files,omitempty"`
	// ConcurrencyBlocks overrides the default block storage concurrency.
	ConcurrencyBlocks int `json:"concurrency_blocks,omitempty"`
	// MaxBufferBytes overrides the default in-flight byte budget.
	MaxBufferBytes int64 `json:"max_buffer_bytes,omitempty"`
	// VerifySample sets the default percentage of uploaded files verified
	// after each sync run.
	VerifySample float64 `json:"verify_sample,omitempty"`
	// QuietPeriod sets the default watch coalescing quiet period (e.g. "2s").
	QuietPeriod string `json:"quiet_period,omitempty"`
	// MaxDelay sets the default watch maximum delay (e.g. "30s").
	MaxDelay string `json:"max_delay,omitempty"`
	// RemotePoll sets the default watch remote event poll interval (e.g. "60s").
	RemotePoll string `json:"remote_poll,omitempty"`
	// ReconcileEvery sets the default watch periodic reconcile interval (e.g. "6h").
	ReconcileEvery string `json:"reconcile_every,omitempty"`
}

// ConfigPath returns the JSON config file path for p under XDG_CONFIG_HOME
// (or ~/.config when XDG_CONFIG_HOME is unset).
func (p Profile) ConfigPath(getenv func(string) string) (string, error) {

	base := getenv("XDG_CONFIG_HOME")
	if !filepath.IsAbs(base) {
		home := getenv("HOME")
		if !filepath.IsAbs(home) {
			return "", fmt.Errorf("find config directory: %w: set HOME or XDG_CONFIG_HOME", ErrNoHome)
		}

		base = filepath.Join(home, ".config")
	}

	return filepath.Join(base, "neutron", "profiles", p.Name+".json"), nil
}

// ReadConfig loads p's optional JSON config file. When the file does not
// exist, it returns a zero [FileConfig], false, and nil error.
func (p Profile) ReadConfig(getenv func(string) string) (FileConfig, bool, error) {

	path, err := p.ConfigPath(getenv)
	if err != nil {
		return FileConfig{}, false, err
	}

	//nolint:gosec // G304: path is built from the validated profile name
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return FileConfig{}, false, nil
	}

	if err != nil {
		return FileConfig{}, false, fmt.Errorf("read profile config %s: %w", path, err)
	}

	var cfg FileConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return FileConfig{}, false, fmt.Errorf("decode profile config %s: %w", path, err)
	}

	return cfg, true, nil
}
