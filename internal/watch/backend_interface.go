package watch

import (
	"context"

	"github.com/jonreyna/neutron/internal/drive/nodes"
	"github.com/jonreyna/neutron/internal/pipeline"
)

// MoverInterface moves and renames remote Drive nodes in place.
type MoverInterface interface {
	// MoveNode moves and/or renames nodeID to newName under newParentID.
	MoveNode(ctx context.Context, nodeID, newParentID, newName string) (nodes.Node, error)
}

// BackendInterface combines [pipeline.BackendInterface] with [MoverInterface]
// for continuous watch-mode synchronization.
type BackendInterface interface {
	pipeline.BackendInterface
	MoverInterface
}
