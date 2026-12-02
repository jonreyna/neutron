package pace

import (
	"io"
	"time"
)

// Config configures an adaptive AIMD [Gate]. Zero fields fall back to safe
// Proton Drive pacing defaults.
type Config struct {
	// API configures concurrency bounds for [api.DomainAPI]. Defaults to
	// Initial=12, Min=1, Max=32.
	API DomainConfig
	// Storage configures concurrency bounds for [api.DomainStorage].
	// Defaults to Initial=16, Min=1, Max=32.
	Storage DomainConfig
	// HalvedStart starts both domains at half of their Initial concurrency
	// (clamped to Min), used on the run following a CAPTCHA stop.
	HalvedStart bool
	// QuietPeriod is the minimum error-free window required before adding
	// one concurrency slot. Defaults to 30s.
	QuietPeriod time.Duration
	// DefaultRetryAfter is used when a 429 response lacks a positive
	// Retry-After header. Defaults to 10s.
	DefaultRetryAfter time.Duration
	// BaseBackoff is the initial exponential backoff for 5xx and transport
	// errors. Defaults to 500ms.
	BaseBackoff time.Duration
	// MaxBackoff caps exponential backoff for 5xx and transport errors.
	// Defaults to 30s.
	MaxBackoff time.Duration
	// MaxJitter caps random jitter added to cooldown waits. Zero uses 1s;
	// a negative value disables jitter for deterministic tests.
	MaxJitter time.Duration
	// Now returns the current clock time. Defaults to [time.Now].
	Now func() time.Time
	// Rand supplies cryptographic random bytes for jitter. Defaults to
	// [crypto/rand.Reader].
	Rand io.Reader
}
