package nodes

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/jonreyna/neutron/internal/drive/api"
)

const (
	// logKeyTrashCount is the slog attribute key for trashed link counts.
	logKeyTrashCount = "count"
)

// Trash moves linkIDs to the Proton Drive volume trash via
// POST /drive/v2/volumes/{volumeID}/trash_multiple, batching requests under
// Proton's per-call limit and invalidating every trashed node from the cache.
func (s *Store) Trash(ctx context.Context, linkIDs ...string) error {

	if len(linkIDs) == 0 {
		return nil
	}

	boot, err := s.ensureBootstrap(ctx)
	if err != nil {
		return err
	}

	for start := 0; start < len(linkIDs); start += loadLinksBatchSize {
		end := min(start+loadLinksBatchSize, len(linkIDs))
		chunk := linkIDs[start:end]

		if err := s.trashBatch(ctx, boot.volumeID, chunk); err != nil {
			return err
		}
	}

	s.logger.DebugContext(
		ctx,
		"trashed drive links",
		slog.String(logKeyVolumeID, boot.volumeID),
		slog.Int(logKeyTrashCount, len(linkIDs)),
	)

	return nil
}

// trashBatch sends one TrashLinks batch, invalidates trashed IDs, and
// returns the first per-link error if any link failed.
func (s *Store) trashBatch(ctx context.Context, volumeID string, chunk []string) error {

	resp, err := s.api.TrashLinks(ctx, volumeID, chunk)
	if err != nil {
		return fmt.Errorf("trash links: %w", err)
	}

	var firstErr error
	for _, item := range resp.Responses {
		if item.Response.Code == api.CodeOK {
			s.cache.delete(item.LinkID)
			continue
		}

		if firstErr == nil {
			firstErr = trashItemError(item)
		}
	}

	return firstErr
}

// trashItemError converts a failing per-link trash response into a typed
// error.
func trashItemError(item api.LinkResponseItem) error {

	if item.Response.Code == api.CodeNotExists {
		return fmt.Errorf("trash link %s: %w", item.LinkID, api.ErrNotFound)
	}

	return fmt.Errorf("trash link %s: %w", item.LinkID, &api.Error{
		Code:    item.Response.Code,
		Message: item.Response.Error,
	})
}
