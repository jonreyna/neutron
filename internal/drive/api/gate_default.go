package api

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// GateDefault is the default [GateInterface] implementation: fixed
// per-domain concurrency caps with Retry-After pausing and exponential
// backoff with jitter.
type GateDefault struct {
	// api paces [DomainAPI] requests.
	api *gateDomainState
	// storage paces [DomainStorage] requests.
	storage *gateDomainState
	// baseBackoff is the initial delay for 5xx and transport retries.
	baseBackoff time.Duration
	// maxBackoff caps exponential backoff.
	maxBackoff time.Duration
	// defaultRetryAfter is the fallback 429 delay when Retry-After is
	// absent or zero.
	defaultRetryAfter time.Duration
	// maxJitter caps the random jitter added to delays; zero means no
	// jitter.
	maxJitter time.Duration
	// now returns the current clock time.
	now func() time.Time
	// rand supplies cryptographic random bytes for jitter.
	rand io.Reader
}

const (
	// defaultAPICap is the starting concurrency limit for metadata calls.
	defaultAPICap = 12
	// defaultStorageCap is the starting concurrency limit for block calls.
	defaultStorageCap = 16
	// defaultBaseBackoff is the initial backoff for 5xx/network errors.
	defaultBaseBackoff = 500 * time.Millisecond
	// defaultMaxBackoff caps exponential backoff for 5xx/network errors.
	defaultMaxBackoff = 30 * time.Second
	// defaultMaxJitter is the default upper bound on jitter.
	defaultMaxJitter = time.Second
	// maxBackoffShift caps bit shifting so exponential backoff cannot
	// overflow [time.Duration].
	maxBackoffShift = 20
	// jitterBytes is the number of random bytes read to compute jitter.
	jitterBytes = 8
)

// NewGateDefault returns a [GateDefault] configured from cfg with defaults
// filled in for any zero fields.
func NewGateDefault(cfg GateConfig) *GateDefault {

	baseBackoff := positiveDurationOr(cfg.BaseBackoff, defaultBaseBackoff)
	maxBackoff := max(positiveDurationOr(cfg.MaxBackoff, defaultMaxBackoff), baseBackoff)

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	rng := cfg.Rand
	if rng == nil {
		rng = rand.Reader
	}

	return &GateDefault{
		api:               newGateDomainState(positiveIntOr(cfg.APICap, defaultAPICap)),
		storage:           newGateDomainState(positiveIntOr(cfg.StorageCap, defaultStorageCap)),
		baseBackoff:       baseBackoff,
		maxBackoff:        maxBackoff,
		defaultRetryAfter: positiveDurationOr(cfg.DefaultRetryAfter, DefaultRetryAfterDelay),
		maxJitter:         normalizeJitter(cfg.MaxJitter),
		now:               nowFn,
		rand:              rng,
	}
}

// Wait waits for any active cooldown in domain to finish and acquires one
// concurrency slot. It returns ctx's error wrapped if canceled while
// waiting.
func (g *GateDefault) Wait(ctx context.Context, domain Domain) error {

	state := g.stateFor(domain)

	if err := g.waitCooldown(ctx, state); err != nil {
		return err
	}

	select {
	case state.sem <- struct{}{}:
	case <-ctx.Done():
		return fmt.Errorf("wait %s gate slot: %w", domain, ctx.Err())
	}

	if err := g.waitCooldown(ctx, state); err != nil {
		state.releaseSlot()
		return err
	}

	return nil
}

// Observe releases domain's concurrency slot and updates domain backoff
// state from resp and err.
func (g *GateDefault) Observe(domain Domain, resp *http.Response, err error) {

	state := g.stateFor(domain)
	defer state.releaseSlot()

	if err != nil {
		if isIgnoredGateError(err) {
			return
		}

		n := state.recordFailure()
		g.pauseFor(state, g.expBackoff(n))

		return
	}

	if resp == nil {
		return
	}

	if resp.StatusCode == http.StatusTooManyRequests {
		delay := g.retryAfterOrDefault(resp.Header.Get("Retry-After"))
		g.pauseFor(state, delay)

		return
	}

	if resp.StatusCode == http.StatusServiceUnavailable {
		if delay, ok := ParseRetryAfter(resp.Header.Get("Retry-After"), g.now()); ok && delay > 0 {
			g.pauseFor(state, delay)
			return
		}
	}

	if resp.StatusCode >= http.StatusInternalServerError {
		n := state.recordFailure()
		g.pauseFor(state, g.expBackoff(n))

		return
	}

	state.recordSuccess()
}

// stateFor returns the per-domain state for domain.
func (g *GateDefault) stateFor(domain Domain) *gateDomainState {

	switch domain {
	case DomainAPI:
		return g.api
	case DomainStorage:
		return g.storage
	default:
		return g.api
	}
}

// waitCooldown sleeps until state's pause deadline has elapsed or ctx is
// canceled.
func (g *GateDefault) waitCooldown(ctx context.Context, state *gateDomainState) error {

	for {
		until := state.pauseUntil()
		delay := until.Sub(g.now())
		if delay <= 0 {
			return nil
		}

		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("wait gate cooldown: %w", ctx.Err())
		}
	}
}

// retryAfterOrDefault parses header, falling back to defaultRetryAfter
// when the header is missing, invalid, or zero.
func (g *GateDefault) retryAfterOrDefault(header string) time.Duration {

	if delay, ok := ParseRetryAfter(header, g.now()); ok && delay > 0 {
		return delay
	}

	return g.defaultRetryAfter
}

// pauseFor advances state's cooldown by delay plus random jitter.
func (g *GateDefault) pauseFor(state *gateDomainState, delay time.Duration) {

	total := delay + g.jitter()
	if total <= 0 {
		return
	}

	state.extendPause(g.now().Add(total))
}

// expBackoff returns BaseBackoff * 2^(attempt-1), capped at MaxBackoff.
func (g *GateDefault) expBackoff(attempt int) time.Duration {

	shift := min(max(attempt-1, 0), maxBackoffShift)

	delay := g.baseBackoff << uint(shift)
	if delay <= 0 || delay > g.maxBackoff {
		return g.maxBackoff
	}

	return delay
}

// jitter returns a uniform duration in [0, maxJitter) using g.rand.
func (g *GateDefault) jitter() time.Duration {

	if g.maxJitter <= 0 {
		return 0
	}

	var buf [jitterBytes]byte
	if _, err := io.ReadFull(g.rand, buf[:]); err != nil {
		return 0
	}

	bound := uint64(g.maxJitter)
	//nolint:gosec // G115: modulo bound < maxJitter fits in int64
	return time.Duration(binary.LittleEndian.Uint64(buf[:]) % bound)
}

// positiveIntOr returns value when positive, otherwise fallback.
func positiveIntOr(value, fallback int) int {

	if value > 0 {
		return value
	}

	return fallback
}

// isIgnoredGateError reports errors that should not trigger exponential
// backoff in [GateDefault].
func isIgnoredGateError(err error) bool {

	return errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, ErrHumanVerification)
}

// positiveDurationOr returns value when positive, otherwise fallback.
func positiveDurationOr(value, fallback time.Duration) time.Duration {

	if value > 0 {
		return value
	}

	return fallback
}

// normalizeJitter resolves GateConfig.MaxJitter (negative disables jitter,
// zero uses defaultMaxJitter).
func normalizeJitter(value time.Duration) time.Duration {

	switch {
	case value < 0:
		return 0
	case value == 0:
		return defaultMaxJitter
	default:
		return value
	}
}
