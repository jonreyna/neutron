package upload

import (
	"errors"
	"fmt"
	"io"
	"os"
)

// readFullAt fills buf from f at offset off. A short read means the file
// shrank since it was stat'ed, which returns [ErrFileChanged].
func readFullAt(f *os.File, buf []byte, off int64) error {

	n, err := f.ReadAt(buf, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("read %s at %d: %w", f.Name(), off, err)
	}

	if n < len(buf) {
		return fmt.Errorf("%s: read %d of %d bytes at %d: %w", f.Name(), n, len(buf), off, ErrFileChanged)
	}

	return nil
}
