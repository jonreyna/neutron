package watch_test

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/jonreyna/neutron/internal/drive/upload"
	"github.com/jonreyna/neutron/internal/pipeline"
	"github.com/jonreyna/neutron/internal/watch"
)

// backendActAfterUpload wraps a watch.BackendInterface and runs act once,
// right after the upload of the file at trigger, while the daemon is still
// inside that upload and hasn't handled the events act causes.
type backendActAfterUpload struct {
	// watch.BackendInterface delegates every call.
	watch.BackendInterface
	// trash delegates TrashNodes, so deletes still reach Drive.
	trash pipeline.TrashBackendInterface
	// trigger is the absolute path whose upload runs act.
	trigger string
	// act changes the local tree.
	act func() error
	// acted ensures act runs once.
	acted atomic.Bool
	// actErr holds act's error, if any, for the test to check.
	actErr atomic.Value
}

// Upload delegates, then runs act after the first upload of trigger.
func (b *backendActAfterUpload) Upload(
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

	if absPath == b.trigger && b.acted.CompareAndSwap(false, true) {
		if actErr := b.act(); actErr != nil {
			b.actErr.Store(actErr)
		}
	}

	return res, nil
}

// TrashNodes delegates to trash.
func (b *backendActAfterUpload) TrashNodes(ctx context.Context, ids ...string) error {

	if err := b.trash.TrashNodes(ctx, ids...); err != nil {
		return fmt.Errorf("delegate trash: %w", err)
	}

	return nil
}
