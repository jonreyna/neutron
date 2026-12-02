package upload

import (
	"fmt"
	"os"
	"time"
)

// fileSnapshot records a local file's size and modification time from fstat,
// taken before a read and compared after it.
type fileSnapshot struct {
	// size is the file size in bytes.
	size int64
	// modTime is the file's modification time.
	modTime time.Time
}

// snapshotOf stats f and rejects anything that is not a regular file.
func snapshotOf(f *os.File) (fileSnapshot, error) {

	info, err := f.Stat()
	if err != nil {
		return fileSnapshot{}, fmt.Errorf("stat %s: %w", f.Name(), err)
	}

	if !info.Mode().IsRegular() {
		return fileSnapshot{}, fmt.Errorf("%s: %w", f.Name(), ErrNotRegularFile)
	}

	return fileSnapshot{size: info.Size(), modTime: info.ModTime()}, nil
}

// verify stats f again and returns [ErrFileChanged] when its size or
// modification time no longer match s.
func (s fileSnapshot) verify(f *os.File) error {

	now, err := snapshotOf(f)
	if err != nil {
		return err
	}

	if now.size != s.size || !now.modTime.Equal(s.modTime) {
		return fmt.Errorf("%s: %w", f.Name(), ErrFileChanged)
	}

	return nil
}

// mtime returns the modification time to record in XAttr: o's override when
// set, otherwise s.modTime.
func (s fileSnapshot) mtime(o *Options) time.Time {

	if o != nil && !o.ModificationTime.IsZero() {
		return o.ModificationTime.UTC()
	}

	return s.modTime.UTC()
}
