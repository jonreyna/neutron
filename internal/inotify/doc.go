// Package inotify wraps Linux inotify via syscall and [os.NewFile] so reads
// integrate with the Go runtime poller and unblock cleanly on Close.
package inotify
