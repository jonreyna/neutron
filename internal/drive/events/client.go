package events

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/nodes"
)

// Client polls Proton Drive v2 volume events and invalidates affected nodes
// in the local [nodes.Store] cache. It is safe for concurrent use.
type Client struct {
	// api sends Proton Drive v2 HTTP requests.
	api *api.Client
	// nodes supplies the volume ID and receives cache invalidations.
	nodes *nodes.Store
	// logger records past-tense diagnostic events.
	logger *slog.Logger
}

const (
	// maxPollPages caps consecutive More=true pages fetched by one Poll call
	// so a misbehaving server cannot loop forever.
	maxPollPages = 100
	// logKeyVolumeID is the slog attribute key for Drive volume IDs.
	logKeyVolumeID = "volume_id"
	// logKeyCursor is the slog attribute key for event cursors.
	logKeyCursor = "cursor"
	// logKeyEvents is the slog attribute key for event counts.
	logKeyEvents = "events"
	// logKeyOldCursor is the slog attribute key for expired cursors.
	logKeyOldCursor = "old_cursor"
	// logKeyNewCursor is the slog attribute key for replacement cursors.
	logKeyNewCursor = "new_cursor"
)

// New constructs an events [Client] from cfg. Both cfg.API and cfg.Nodes are
// required.
func New(cfg *Config) (*Client, error) {

	if cfg == nil || cfg.API == nil {
		return nil, ErrMissingAPI
	}

	if cfg.Nodes == nil {
		return nil, ErrMissingNodes
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	return &Client{
		api:    cfg.API,
		nodes:  cfg.Nodes,
		logger: logger,
	}, nil
}

// LatestCursor queries GET /drive/volumes/{volumeID}/events/latest and
// returns the current volume event cursor.
func (c *Client) LatestCursor(ctx context.Context) (Cursor, error) {

	volID, err := c.nodes.VolumeID(ctx)
	if err != nil {
		return "", fmt.Errorf("resolve volume for latest cursor: %w", err)
	}

	resp, err := c.api.LatestEventID(ctx, volID)
	if err != nil {
		return "", fmt.Errorf("fetch latest event cursor: %w", err)
	}

	c.logger.DebugContext(
		ctx,
		"fetched latest drive event cursor",
		slog.String(logKeyVolumeID, volID),
		slog.String(logKeyCursor, resp.EventID),
	)

	return Cursor(resp.EventID), nil
}

// Poll fetches volume events since since, draining paginated pages while the
// server sets More=true. When since is empty, Poll returns the current
// cursor from [Client.LatestCursor] with no events. When the server reports
// Refresh=true, Poll returns the fresh cursor alongside
// [api.ErrCursorExpired].
func (c *Client) Poll(ctx context.Context, since Cursor) (PollResult, error) {

	if since == "" {
		latest, err := c.LatestCursor(ctx)
		if err != nil {
			return PollResult{}, err
		}

		return PollResult{Cursor: latest}, nil
	}

	volID, err := c.nodes.VolumeID(ctx)
	if err != nil {
		return PollResult{}, fmt.Errorf("resolve volume for events poll: %w", err)
	}

	return c.drainPages(ctx, volID, since)
}

// drainPages fetches up to maxPollPages event pages starting from since.
func (c *Client) drainPages(ctx context.Context, volID string, since Cursor) (PollResult, error) {

	cursor := since
	var collected []Event
	var more bool

	for range maxPollPages {
		resp, err := c.api.Events(ctx, volID, string(cursor))
		if err != nil {
			return PollResult{}, fmt.Errorf("fetch volume events: %w", err)
		}

		if resp.Refresh {
			return c.handleExpiredCursor(ctx, volID, cursor, resp.EventID)
		}

		collected = c.appendEvents(collected, resp.Events)
		next := Cursor(resp.EventID)
		more = resp.More
		if next == "" || next == cursor {
			cursor = next
			break
		}

		cursor = next
		if !more {
			break
		}
	}

	c.logger.DebugContext(
		ctx,
		"polled drive events",
		slog.String(logKeyVolumeID, volID),
		slog.Int(logKeyEvents, len(collected)),
		slog.String(logKeyCursor, string(cursor)),
	)

	return PollResult{
		Events: collected,
		Cursor: cursor,
		More:   more,
	}, nil
}

// handleExpiredCursor logs cursor expiry and returns the refreshed cursor
// with api.ErrCursorExpired.
func (c *Client) handleExpiredCursor(
	ctx context.Context,
	volID string,
	oldCursor Cursor,
	newCursor string,
) (PollResult, error) {

	c.logger.WarnContext(
		ctx,
		"expired drive event cursor",
		slog.String(logKeyVolumeID, volID),
		slog.String(logKeyOldCursor, string(oldCursor)),
		slog.String(logKeyNewCursor, newCursor),
	)

	return PollResult{Cursor: Cursor(newCursor)}, fmt.Errorf(
		"volume %s cursor %s: %w",
		volID,
		oldCursor,
		api.ErrCursorExpired,
	)
}

// appendEvents converts wire items to [Event] values and invalidates their
// cached entries in c.nodes.
func (c *Client) appendEvents(dst []Event, items []api.EventItem) []Event {

	for _, item := range items {
		ev := Event{
			ID:        item.EventID,
			Type:      item.EventType,
			LinkID:    item.Link.LinkID,
			ParentID:  item.Link.ParentLinkID,
			IsShared:  item.Link.IsShared,
			IsTrashed: item.Link.IsTrashed,
		}
		if ev.LinkID != "" {
			c.nodes.Invalidate(ev.LinkID)
		}

		dst = append(dst, ev)
	}

	return dst
}
