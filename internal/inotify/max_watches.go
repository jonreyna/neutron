package inotify

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

const (
	// procMaxUserWatchesPath is the Linux sysctl reporting the per-user
	// inotify watch limit.
	procMaxUserWatchesPath = "/proc/sys/fs/inotify/max_user_watches"
	// fallbackMaxUserWatches is used if procfs cannot be read.
	fallbackMaxUserWatches = 8192
)

// MaxUserWatches reads /proc/sys/fs/inotify/max_user_watches and returns the
// kernel's configured per-user watch limit.
func MaxUserWatches() (int, error) {
	return ReadMaxUserWatches(procMaxUserWatchesPath)
}

// ReadMaxUserWatches parses an integer watch limit from path.
func ReadMaxUserWatches(path string) (int, error) {

	//nolint:gosec // G304: path is /proc/sys/fs/inotify/max_user_watches or a test file
	raw, err := os.ReadFile(path)
	if err != nil {
		return fallbackMaxUserWatches, fmt.Errorf("read max_user_watches %s: %w", path, err)
	}

	val, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || val <= 0 {
		return fallbackMaxUserWatches, fmt.Errorf("parse max_user_watches %q: %w", strings.TrimSpace(string(raw)), err)
	}

	return val, nil
}
