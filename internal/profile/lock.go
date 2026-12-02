package profile

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"syscall"
)

// Lock holds an exclusive non-blocking advisory flock on a profile's state
// directory so only one mutating neutron process runs per profile at once.
type Lock struct {
	// file is the open lock file descriptor holding the flock.
	file *os.File
}

const (
	// lockFileName is the filename of the per-profile flock file.
	lockFileName = "lock"
	// lockFilePerm restricts the lock file to owner read/write.
	lockFilePerm os.FileMode = 0o600
)

// Lock acquires an exclusive non-blocking flock on p's state directory. If
// another process holds the lock, it returns an error wrapping [ErrLocked].
func (p Profile) Lock() (*Lock, error) {

	if err := p.ensureStateDir(); err != nil {
		return nil, err
	}

	path := filepath.Join(p.StateDir, lockFileName)

	//nolint:gosec // G304: path is built from the validated profile state dir
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, lockFilePerm)
	if err != nil {
		return nil, fmt.Errorf("open profile lock: %w", err)
	}

	fd, err := safeFD(f.Fd())
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}

	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		closeErr := f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, errors.Join(fmt.Errorf("profile %q: %w", p.Name, ErrLocked), closeErr)
		}

		return nil, errors.Join(fmt.Errorf("lock profile %q: %w", p.Name, err), closeErr)
	}

	return &Lock{file: f}, nil
}

// Release unlocks and closes the profile lock file. Calling Release more
// than once is a no-op.
func (l *Lock) Release() error {

	if l == nil || l.file == nil {
		return nil
	}

	f := l.file
	l.file = nil

	fd, err := safeFD(f.Fd())
	if err != nil {
		return errors.Join(err, f.Close())
	}

	unlockErr := syscall.Flock(fd, syscall.LOCK_UN)
	closeErr := f.Close()
	if unlockErr != nil {
		return errors.Join(fmt.Errorf("unlock profile: %w", unlockErr), closeErr)
	}

	if closeErr != nil {
		return fmt.Errorf("close profile lock: %w", closeErr)
	}

	return nil
}

// safeFD converts a uintptr file descriptor to int after bounds checking.
func safeFD(fd uintptr) (int, error) {

	if fd > math.MaxInt {
		return 0, fmt.Errorf("file descriptor %d overflows int: %w", fd, ErrInvalidName)
	}

	return int(fd), nil
}
