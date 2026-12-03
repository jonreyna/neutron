package pipeline

import (
	"context"

	"github.com/jonreyna/neutron/internal/drive/events"
)

// EventBackendInterface is optionally implemented by a [BackendInterface]
// to enable rule 0 (event-based remote change detection).
type EventBackendInterface interface {
	// PollEvents fetches volume events since since, returning
	// [api.ErrCursorExpired] with a fresh replacement cursor when the
	// server requires a full verification pass.
	PollEvents(ctx context.Context, since events.Cursor) (events.PollResult, error)
}
