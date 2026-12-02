package pace

import "time"

// DomainStats is a point-in-time snapshot of one domain's AIMD pacing state.
type DomainStats struct {
	// Limit is the current dynamic concurrency limit.
	Limit int
	// MinLimit is the configured concurrency floor.
	MinLimit int
	// MaxLimit is the configured concurrency cap.
	MaxLimit int
	// InFlight is the number of active requests currently holding slots.
	InFlight int
	// RateLimits is the total count of 429 or Retry-After 503 responses
	// observed in this domain.
	RateLimits int64
	// TransientErrors is the total count of 5xx or transport errors
	// observed in this domain.
	TransientErrors int64
	// Completed is the total count of non-error responses observed.
	Completed int64
	// PausedUntil is the active cooldown deadline, or zero if not paused.
	PausedUntil time.Time
}
