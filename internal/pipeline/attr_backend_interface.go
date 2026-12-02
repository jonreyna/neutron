package pipeline

import "context"

// AttrBackendInterface provides remote attribute inspection and cache
// invalidation for conflict adoption and dirty-node verification.
type AttrBackendInterface interface {
	// RemoteSHA1 decrypts the active revision XAttr of nodeID and returns
	// its 20-byte SHA-1 digest and whether one was present.
	RemoteSHA1(ctx context.Context, nodeID string) ([20]byte, bool, error)
	// InvalidateNode evicts nodeID from any client metadata cache so the
	// next GetNode fetches fresh state from the server.
	InvalidateNode(nodeID string)
}
