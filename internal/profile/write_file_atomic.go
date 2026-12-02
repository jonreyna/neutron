package profile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// writeFileAtomic writes data to name in dir so that readers see either the
// old file or the whole new one. It writes a temporary file in dir (mode
// 0600, from [os.CreateTemp]), fsyncs it, renames it over name, and fsyncs
// dir. The temporary name is unique, so concurrent writers don't clobber
// each other's half-written files.
func writeFileAtomic(dir, name string, data []byte) error {

	f, err := os.CreateTemp(dir, name+".*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary %s: %w", name, err)
	}

	tmp := f.Name()

	_, writeErr := f.Write(data)
	if writeErr == nil {
		writeErr = f.Sync()
	}

	closeErr := f.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return errors.Join(fmt.Errorf("write %s: %w", tmp, err), os.Remove(tmp))
	}

	dst := filepath.Join(dir, name)
	if err := os.Rename(tmp, dst); err != nil {
		return errors.Join(fmt.Errorf("rename %s: %w", dst, err), os.Remove(tmp))
	}

	return syncDir(dir)
}

// syncDir fsyncs dir so a rename inside it is durable.
func syncDir(dir string) error {

	//nolint:gosec // G304: dir is the profile's state directory
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open %s: %w", dir, err)
	}

	syncErr := d.Sync()
	closeErr := d.Close()

	if err := errors.Join(syncErr, closeErr); err != nil {
		return fmt.Errorf("sync %s: %w", dir, err)
	}

	return nil
}
