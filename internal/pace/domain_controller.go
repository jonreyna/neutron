package pace

import (
	"sync"
	"time"
)

// domainController holds the mutex-protected AIMD concurrency and cooldown
// state for one request domain.
type domainController struct {
	// mu guards all mutable fields below.
	mu sync.Mutex
	// limit is the current dynamic concurrency limit.
	limit int
	// minLimit is the concurrency floor (>= 1).
	minLimit int
	// maxLimit is the concurrency ceiling (>= minLimit).
	maxLimit int
	// inFlight counts active callers holding a slot.
	inFlight int
	// pauseUntil is the monotonic domain-wide cooldown deadline.
	pauseUntil time.Time
	// halvedUntil prevents halving limit more than once per cooldown window.
	halvedUntil time.Time
	// quietSince records when the current error-free recovery window began.
	quietSince time.Time
	// quietSuccesses counts completed requests during the quiet window.
	quietSuccesses int
	// failures counts consecutive 5xx or transport failures for backoff.
	failures int
	// rateLimits counts total 429 / Retry-After 503 events observed.
	rateLimits int64
	// transientErrors counts total 5xx / transport errors observed.
	transientErrors int64
	// completed counts total successful responses observed.
	completed int64
	// changed is closed and replaced whenever waiters should re-evaluate.
	changed chan struct{}
}

const (
	// halveDivisor halves concurrency on multiplicative decrease.
	halveDivisor = 2
	// recoverySuccessMultiplier requires 2*limit completions before +1.
	recoverySuccessMultiplier = 2
)

// newDomainController constructs a controller normalized from cfg and defaults.
func newDomainController(cfg DomainConfig, defInitial, defMax int) *domainController {

	minLim := max(cfg.Min, 1)
	maxLim := max(positiveIntOr(cfg.Max, defMax), minLim)
	initial := min(max(positiveIntOr(cfg.Initial, defInitial), minLim), maxLim)

	return &domainController{
		limit:    initial,
		minLimit: minLim,
		maxLimit: maxLim,
		changed:  make(chan struct{}),
	}
}

// signalLocked wakes every goroutine blocked in Wait on d. Caller must hold
// d.mu.
func (d *domainController) signalLocked() {

	close(d.changed)
	d.changed = make(chan struct{})
}

// releaseLocked decrements inFlight without dropping below zero. Caller must
// hold d.mu.
func (d *domainController) releaseLocked() {

	if d.inFlight > 0 {
		d.inFlight--
	}
}

// recordRateLimitLocked extends the cooldown pause, halves concurrency at
// most once per cooldown period, and resets quiet recovery tracking.
func (d *domainController) recordRateLimitLocked(now time.Time, delay time.Duration) {

	d.rateLimits++
	d.failures = 0

	target := now.Add(delay)
	if target.After(d.pauseUntil) {
		d.pauseUntil = target
	}

	if d.halvedUntil.IsZero() || !now.Before(d.halvedUntil) {
		d.limit = max(d.limit/halveDivisor, d.minLimit)
		d.halvedUntil = d.pauseUntil
	} else if d.pauseUntil.After(d.halvedUntil) {
		d.halvedUntil = d.pauseUntil
	}

	d.quietSince = d.pauseUntil
	d.quietSuccesses = 0
}

// recordTransientLocked increments the failure streak, extends the cooldown
// pause, and resets quiet recovery tracking.
func (d *domainController) recordTransientLocked(now time.Time, backoff time.Duration) {

	d.transientErrors++
	d.failures++

	if backoff > 0 {
		target := now.Add(backoff)
		if target.After(d.pauseUntil) {
			d.pauseUntil = target
		}
	}

	d.quietSince = time.Time{}
	d.quietSuccesses = 0
}

// recordSuccessLocked records a non-error response and performs additive
// increase (+1) once quietPeriod and 2*limit completions have been met.
func (d *domainController) recordSuccessLocked(now time.Time, quietPeriod time.Duration) {

	d.completed++
	d.failures = 0

	if d.limit >= d.maxLimit {
		d.quietSince = time.Time{}
		d.quietSuccesses = 0

		return
	}

	if !d.pauseUntil.IsZero() && now.Before(d.pauseUntil) {
		return
	}

	if d.quietSince.IsZero() {
		d.quietSince = now
	}

	d.quietSuccesses++
	if now.Sub(d.quietSince) >= quietPeriod && d.quietSuccesses >= d.limit*recoverySuccessMultiplier {
		d.limit++
		d.quietSince = now
		d.quietSuccesses = 0
	}
}

// stats returns a point-in-time [DomainStats] snapshot for d.
func (d *domainController) stats() DomainStats {

	d.mu.Lock()
	snap := DomainStats{
		Limit:           d.limit,
		MinLimit:        d.minLimit,
		MaxLimit:        d.maxLimit,
		InFlight:        d.inFlight,
		RateLimits:      d.rateLimits,
		TransientErrors: d.transientErrors,
		Completed:       d.completed,
		PausedUntil:     d.pauseUntil,
	}
	d.mu.Unlock()

	return snap
}
