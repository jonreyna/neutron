package inotify

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
)

// Watcher wraps a Linux inotify file descriptor created with
// IN_NONBLOCK|IN_CLOEXEC on Go's runtime poller so ReadEvents unblocks
// immediately when Close is called.
type Watcher struct {
	// mu guards closed and serializes watch add/remove against Close.
	mu sync.Mutex
	// file wraps the non-blocking inotify fd on the Go runtime netpoller.
	file *os.File
	// fd stores the raw file descriptor for InotifyAddWatch / RmWatch.
	fd int
	// closed reports whether Close has been called.
	closed bool
}

const (
	// eventHeaderSize is the fixed byte size of Linux struct inotify_event
	// (int32 wd + uint32 mask + uint32 cookie + uint32 len).
	eventHeaderSize = 16
	// wdOffset is the byte offset of wd in struct inotify_event.
	wdOffset = 0
	// maskOffset is the byte offset of mask in struct inotify_event.
	maskOffset = 4
	// cookieOffset is the byte offset of cookie in struct inotify_event.
	cookieOffset = 8
	// nameLenOffset is the byte offset of len in struct inotify_event.
	nameLenOffset = 12
	// ReadBufSize is the recommended byte buffer size for ReadEvents.
	ReadBufSize = 64 << 10
)

// New creates a new non-blocking, close-on-exec Linux inotify [Watcher].
func New() (*Watcher, error) {

	fd, err := syscall.InotifyInit1(syscall.IN_NONBLOCK | syscall.IN_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("inotify_init1: %w", err)
	}

	return &Watcher{
		file: os.NewFile(uintptr(fd), "inotify"),
		fd:   fd,
	}, nil
}

// AddWatch registers dirPath with [DefaultWatchMask] and returns its watch
// descriptor.
func (w *Watcher) AddWatch(dirPath string) (int32, error) {

	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return 0, ErrClosed
	}

	wd, err := syscall.InotifyAddWatch(w.fd, dirPath, DefaultWatchMask)
	if err != nil {
		return 0, fmt.Errorf("inotify_add_watch %q: %w", dirPath, err)
	}

	return int32(wd), nil //nolint:gosec // G115: Linux watch descriptors are positive int32 values
}

// RemoveWatch unregisters watch descriptor wd.
func (w *Watcher) RemoveWatch(wd int32) error {

	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return nil
	}

	//nolint:gosec // G115: valid Linux watch descriptors are non-negative
	if _, err := syscall.InotifyRmWatch(w.fd, uint32(wd)); err != nil && !errors.Is(err, syscall.EINVAL) {
		return fmt.Errorf("inotify_rm_watch %d: %w", wd, err)
	}

	return nil
}

// ReadEvents blocks on the Go runtime poller until one or more kernel
// inotify events arrive or Close is called.
func (w *Watcher) ReadEvents(buf []byte) ([]Event, error) {

	if len(buf) < eventHeaderSize {
		buf = make([]byte, ReadBufSize)
	}

	n, err := w.file.Read(buf)
	if err != nil {
		if errors.Is(err, os.ErrClosed) || errors.Is(err, io.EOF) {
			return nil, ErrClosed
		}

		return nil, fmt.Errorf("read inotify events: %w", err)
	}

	return DecodeEvents(buf[:n])
}

// Close closes the underlying inotify file descriptor and unblocks any
// concurrent [Watcher.ReadEvents] call.
func (w *Watcher) Close() error {

	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}

	w.closed = true
	f := w.file
	w.mu.Unlock()

	if err := f.Close(); err != nil {
		return fmt.Errorf("close inotify watcher: %w", err)
	}

	return nil
}

// DecodeEvents decodes raw bytes read from a Linux inotify file descriptor
// into a slice of [Event] values.
func DecodeEvents(raw []byte) ([]Event, error) {

	var out []Event
	for offset := 0; offset < len(raw); {
		if len(raw)-offset < eventHeaderSize {
			return out, ErrShortEvent
		}

		hdr := raw[offset : offset+eventHeaderSize]
		wd := int32(binary.LittleEndian.Uint32(hdr[wdOffset:maskOffset])) //nolint:gosec // G115: signed kernel wd
		mask := binary.LittleEndian.Uint32(hdr[maskOffset:cookieOffset])
		cookie := binary.LittleEndian.Uint32(hdr[cookieOffset:nameLenOffset])
		nameLen := int(binary.LittleEndian.Uint32(hdr[nameLenOffset:eventHeaderSize]))

		end := offset + eventHeaderSize + nameLen
		if end > len(raw) || nameLen < 0 {
			return out, ErrShortEvent
		}

		name := ""
		if nameLen > 0 {
			nameBytes := raw[offset+eventHeaderSize : end]
			if nul := bytes.IndexByte(nameBytes, 0); nul >= 0 {
				nameBytes = nameBytes[:nul]
			}

			name = string(nameBytes)
		}

		out = append(out, Event{
			WD:     wd,
			Mask:   mask,
			Cookie: cookie,
			Name:   name,
		})
		offset = end
	}

	return out, nil
}
