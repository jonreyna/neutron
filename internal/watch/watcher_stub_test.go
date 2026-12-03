package watch

import (
	"fmt"

	"github.com/jonreyna/neutron/internal/inotify"
)

// watcherStub is a [WatcherInterface] whose AddWatch fails with errs[path]
// and otherwise hands out increasing descriptors.
type watcherStub struct {
	// errs maps an absolute directory path to the error AddWatch returns.
	errs map[string]error
	// next is the last descriptor handed out.
	next int32
}

// AddWatch returns errs[dirPath], wrapped like [inotify.Watcher] wraps it,
// or a new descriptor.
func (w *watcherStub) AddWatch(dirPath string) (int32, error) {

	if err, ok := w.errs[dirPath]; ok {
		return 0, fmt.Errorf("inotify_add_watch %q: %w", dirPath, err)
	}

	w.next++

	return w.next, nil
}

// ReadEvents returns no events.
func (*watcherStub) ReadEvents([]byte) ([]inotify.Event, error) { return nil, nil }

// Close does nothing.
func (*watcherStub) Close() error { return nil }
