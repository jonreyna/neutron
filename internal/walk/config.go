package walk

import (
	"io/fs"

	"github.com/jonreyna/neutron/internal/filter"
)

// Config configures a [Scanner]. A nil Config uses defaults (no excludes and
// Linux st_dev extraction via [filter.DeviceID]).
type Config struct {
	// Excludes optionally excludes matching directories and files before
	// descent or classification.
	Excludes *filter.Matcher
	// DeviceOf optionally overrides st_dev extraction for relPath and info
	// (useful for simulating mount crossings in tests). Nil defaults to
	// [filter.DeviceID].
	DeviceOf func(relPath string, info fs.FileInfo) (uint64, bool)
}
