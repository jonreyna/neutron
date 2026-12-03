package watch

import "github.com/jonreyna/neutron/internal/inotify"

// WatcherInterface abstracts [*inotify.Watcher] so tests can inject
// simulated kernel events such as IN_Q_OVERFLOW.
type WatcherInterface interface {
	// AddWatch adds an inotify watch on dirPath and returns its descriptor.
	AddWatch(dirPath string) (int32, error)
	// ReadEvents blocks until kernel events arrive or Close is called.
	ReadEvents(buf []byte) ([]inotify.Event, error)
	// Close stops the watcher and unblocks any active ReadEvents call.
	Close() error
}
