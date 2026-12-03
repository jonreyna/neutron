package watch_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jonreyna/neutron/internal/drive/upload"
	"github.com/jonreyna/neutron/internal/watch"
)

// backendRenameAfterUpload wraps a watch.BackendInterface and renames a
// folder right after the first upload of a file inside it, so the rename
// lands while the daemon is still applying the rest of that folder's
// changes.
type backendRenameAfterUpload struct {
	// watch.BackendInterface delegates every call.
	watch.BackendInterface
	// oldDir is the absolute folder whose first file upload triggers the
	// rename.
	oldDir string
	// newDir is the absolute path oldDir is renamed to.
	newDir string
	// renamed ensures the rename happens once.
	renamed atomic.Bool
	// renameErr holds the rename's error, if any, for the test to check.
	renameErr atomic.Value
}

// Upload delegates, then renames oldDir to newDir after the first upload
// from inside it.
func (b *backendRenameAfterUpload) Upload(
	ctx context.Context,
	parentID string,
	name string,
	absPath string,
	mtime time.Time,
) (upload.Result, error) {

	res, err := b.BackendInterface.Upload(ctx, parentID, name, absPath, mtime)
	if err != nil {
		return upload.Result{}, fmt.Errorf("delegate upload: %w", err)
	}

	if strings.HasPrefix(absPath, b.oldDir+string(filepath.Separator)) && b.renamed.CompareAndSwap(false, true) {
		if renameErr := os.Rename(b.oldDir, b.newDir); renameErr != nil {
			b.renameErr.Store(renameErr)
		}
	}

	return res, nil
}
