package pipeline

import (
	"context"
	"time"

	"github.com/jonreyna/neutron/internal/drive/upload"
)

// FileBackendInterface provides Drive file preparation, upload, and revision
// operations needed by the pipeline.
type FileBackendInterface interface {
	// Prepare reads, hashes, and encrypts a small local file at absPath
	// ahead of the network.
	Prepare(ctx context.Context, parentID, name, absPath string, mtime time.Time) (*PreparedFile, error)
	// Upload streams a local file at absPath as a new Drive file.
	Upload(ctx context.Context, parentID, name, absPath string, mtime time.Time) (upload.Result, error)
	// UploadRevision uploads a local file at absPath as a new revision of
	// fileID.
	UploadRevision(ctx context.Context, fileID, absPath string, mtime time.Time) (upload.Result, error)
}
