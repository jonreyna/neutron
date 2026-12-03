package inotify

import "syscall"

// Event is one decoded Linux inotify event.
type Event struct {
	// WD is the watch descriptor returned by [Watcher.AddWatch], or -1 for
	// queue-level events such as [MaskQOverflow].
	WD int32
	// Mask is the bitmask of inotify event flags.
	Mask uint32
	// Cookie links paired IN_MOVED_FROM and IN_MOVED_TO events.
	Cookie uint32
	// Name is the optional child filename within the watched directory.
	Name string
}

const (
	// MaskCloseWrite fires when a file opened for writing is closed.
	MaskCloseWrite uint32 = syscall.IN_CLOSE_WRITE
	// MaskCreate fires when a file or directory is created in a watched dir.
	MaskCreate uint32 = syscall.IN_CREATE
	// MaskDelete fires when a file or directory is deleted in a watched dir.
	MaskDelete uint32 = syscall.IN_DELETE
	// MaskDeleteSelf fires when a watched directory itself is deleted.
	MaskDeleteSelf uint32 = syscall.IN_DELETE_SELF
	// MaskMovedFrom fires when an entry is moved out of a watched dir.
	MaskMovedFrom uint32 = syscall.IN_MOVED_FROM
	// MaskMovedTo fires when an entry is moved into a watched dir.
	MaskMovedTo uint32 = syscall.IN_MOVED_TO
	// MaskMoveSelf fires when a watched directory itself is moved.
	MaskMoveSelf uint32 = syscall.IN_MOVE_SELF
	// MaskAttrib fires when file or directory metadata (such as mtime) changes.
	MaskAttrib uint32 = syscall.IN_ATTRIB
	// MaskIsDir indicates the subject of the event is a directory.
	MaskIsDir uint32 = syscall.IN_ISDIR
	// MaskQOverflow indicates the kernel inotify event queue overflowed.
	MaskQOverflow uint32 = syscall.IN_Q_OVERFLOW
	// MaskIgnored indicates a watch was removed explicitly or by deletion.
	MaskIgnored uint32 = syscall.IN_IGNORED

	// DefaultWatchMask is the exact event set used by neutron watch (never
	// including IN_MODIFY).
	DefaultWatchMask uint32 = MaskCloseWrite |
		MaskCreate |
		MaskDelete |
		MaskDeleteSelf |
		MaskMovedFrom |
		MaskMovedTo |
		MaskMoveSelf |
		MaskAttrib |
		syscall.IN_DONT_FOLLOW |
		syscall.IN_ONLYDIR
)

// IsDir reports whether e's subject is a directory.
func (e Event) IsDir() bool { return e.Mask&MaskIsDir != 0 }

// IsOverflow reports whether e signals an inotify event queue overflow.
func (e Event) IsOverflow() bool { return e.Mask&MaskQOverflow != 0 }
