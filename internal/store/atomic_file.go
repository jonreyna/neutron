package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// File and directory permissions for profile state files.
const (
	// dirPerm restricts profile state directories to the owning user.
	dirPerm os.FileMode = 0o700
	// filePerm restricts store files to the owning user.
	filePerm os.FileMode = 0o600
)

// writeFileAtomic writes data to a temporary file in dir, fsyncs it,
// renames it over name, and fsyncs dir.
func writeFileAtomic(dir, name string, data []byte) error {

	tmpPath := filepath.Join(dir, name+".tmp")
	dstPath := filepath.Join(dir, name)

	//nolint:gosec // G304: dir is the opened store directory and name is an internal constant
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, filePerm)
	if err != nil {
		return fmt.Errorf("create %s: %w", tmpPath, err)
	}

	if err := writeAndSyncFile(f, data); err != nil {
		return errors.Join(fmt.Errorf("write %s: %w", tmpPath, err), os.Remove(tmpPath))
	}

	if err := os.Rename(tmpPath, dstPath); err != nil {
		return errors.Join(fmt.Errorf("rename %s: %w", dstPath, err), os.Remove(tmpPath))
	}

	return syncDir(dir)
}

// writeAndSyncFile writes data to f, fsyncs f, and closes f.
func writeAndSyncFile(f *os.File, data []byte) error {

	if _, err := f.Write(data); err != nil {
		return errors.Join(fmt.Errorf("write: %w", err), f.Close())
	}

	if err := f.Sync(); err != nil {
		return errors.Join(fmt.Errorf("sync: %w", err), f.Close())
	}

	if err := f.Close(); err != nil {
		return fmt.Errorf("close: %w", err)
	}

	return nil
}

// syncDir fsyncs a directory so renames and creations within it are durable.
func syncDir(dir string) error {

	//nolint:gosec // G304: dir is the opened store directory
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open dir %s: %w", dir, err)
	}

	syncErr := d.Sync()
	closeErr := d.Close()

	if syncErr != nil {
		return fmt.Errorf("sync dir %s: %w", dir, syncErr)
	}

	if closeErr != nil {
		return fmt.Errorf("close dir %s: %w", dir, closeErr)
	}

	return nil
}
