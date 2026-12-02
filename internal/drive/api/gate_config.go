package api

import (
	"io"
	"time"
)

// GateConfig configures [GateDefault]. Zero fields fall back to safe
// defaults matching Proton's rate-limit guidance.
type GateConfig struct {
	// APICap is the maximum concurrent requests in [DomainAPI].
	APICap int
	// StorageCap is the maximum concurrent requests in [DomainStorage].
	StorageCap int
	// BaseBackoff is the initial exponential backoff for 5xx and transport
	// errors.
	BaseBackoff time.Duration
	// MaxBackoff caps exponential backoff for repeated 5xx or transport
	// errors.
	MaxBackoff time.Duration
	// DefaultRetryAfter is used when a 429 response has no Retry-After
	// header or a zero value.
	DefaultRetryAfter time.Duration
	// MaxJitter is the upper bound on random jitter added to cooldown
	// waits. Set NegativeJitterDisabled or leave zero for the 1s default;
	// use a negative value to disable jitter in deterministic tests.
	MaxJitter time.Duration
	// Now returns the current time; defaults to [time.Now].
	Now func() time.Time
	// Rand supplies random bytes for jitter; defaults to
	// [crypto/rand.Reader].
	Rand io.Reader
}
