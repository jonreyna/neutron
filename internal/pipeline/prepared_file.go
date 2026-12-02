package pipeline

import (
	"context"

	"github.com/jonreyna/neutron/internal/drive/upload"
)

// PreparedFile holds an encrypted small file ready to be sent over the
// network by a send worker.
type PreparedFile struct {
	// SendFunc executes the remote create, block upload, and commit.
	SendFunc func(ctx context.Context) (upload.Result, error)
	// SizeBytes is the plaintext size in bytes.
	SizeBytes int64
}

// Send creates the remote draft, uploads its encrypted block, and commits
// the revision.
func (p *PreparedFile) Send(ctx context.Context) (upload.Result, error) {

	return p.SendFunc(ctx)
}

// Size returns the plaintext size in bytes.
func (p *PreparedFile) Size() int64 { return p.SizeBytes }
