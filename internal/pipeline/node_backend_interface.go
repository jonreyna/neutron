package pipeline

import (
	"context"
	"time"

	"github.com/jonreyna/neutron/internal/drive/nodes"
)

// NodeBackendInterface provides Drive folder and node metadata operations
// needed by the pipeline.
type NodeBackendInterface interface {
	// ResolveDest resolves the remote destination path, creating missing
	// folder segments when mode is [nodes.ResolveCreate].
	ResolveDest(ctx context.Context, dest string, mode nodes.ResolveMode) (nodes.Node, error)
	// CreateFolder creates a child folder under parentID.
	CreateFolder(ctx context.Context, parentID, name string, mtime time.Time) (nodes.Node, error)
	// GetNode loads fresh metadata for a remote node ID.
	GetNode(ctx context.Context, id string) (nodes.Node, error)
}
