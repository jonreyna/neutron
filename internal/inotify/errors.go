package inotify

import "errors"

// ErrClosed reports an operation attempted on a closed [Watcher].
var ErrClosed = errors.New("watcher closed")

// ErrShortEvent reports a truncated Linux inotify_event record.
var ErrShortEvent = errors.New("short inotify event")
