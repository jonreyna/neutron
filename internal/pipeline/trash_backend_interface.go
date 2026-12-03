package pipeline

import "context"

// TrashBackendInterface is optionally implemented by a [BackendInterface]
// to enable rule 5 (--delete moves locally deleted remote items to trash).
type TrashBackendInterface interface {
	// TrashNodes moves the given remote Drive link IDs to volume trash.
	TrashNodes(ctx context.Context, ids ...string) error
}
