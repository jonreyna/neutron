package api

import (
	"context"
	"net/http"
)

// GateInterface paces outbound Drive requests across [DomainAPI] and
// [DomainStorage]. Every request calls Wait before sending an attempt and
// Observe once the attempt finishes.
type GateInterface interface {
	// Wait blocks until a concurrency slot is available and any active
	// cooldown for domain has elapsed, or until ctx is canceled.
	Wait(ctx context.Context, domain Domain) error
	// Observe releases the concurrency slot for domain and records the
	// response or transport error to adjust pacing and backoff.
	Observe(domain Domain, resp *http.Response, err error)
}
