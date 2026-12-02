package pace

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
)

// Gate implements [api.GateInterface] with per-domain AIMD concurrency
// control, Retry-After domain pausing, exponential backoff on 5xx/transport
// errors, and immediate stop on human verification. Gate is safe for
// concurrent use.
type Gate struct {
	// api paces metadata and control-plane API calls.
	api *domainController
	// storage paces block upload and download storage calls.
	storage *domainController
	// quietPeriod is the quiet duration before additive increase.
	quietPeriod time.Duration
	// defaultRetryAfter is the fallback 429 delay when Retry-After is absent.
	defaultRetryAfter time.Duration
	// baseBackoff is the initial exponential backoff for transient errors.
	baseBackoff time.Duration
	// maxBackoff caps exponential backoff.
	maxBackoff time.Duration
	// maxJitter caps random jitter added to cooldown delays; 0 disables it.
	maxJitter time.Duration
	// now returns the current clock time.
	now func() time.Time
	// rand supplies random bytes for jitter.
	rand io.Reader
	// stopped records whether human verification halted the gate.
	stopped atomic.Bool
}

const (
	// DefaultAPIInitial is the default starting concurrency for DomainAPI.
	DefaultAPIInitial = 12
	// DefaultAPIMax is the default maximum concurrency for DomainAPI.
	DefaultAPIMax = 32
	// DefaultStorageInitial is the default starting concurrency for
	// DomainStorage.
	DefaultStorageInitial = 16
	// DefaultStorageMax is the default maximum concurrency for DomainStorage.
	DefaultStorageMax = 32
	// DefaultQuietPeriod is the default error-free recovery period.
	DefaultQuietPeriod = 30 * time.Second
	// defaultBaseBackoff is the initial backoff for 5xx/transport failures.
	defaultBaseBackoff = 500 * time.Millisecond
	// defaultMaxBackoff caps exponential backoff for 5xx/transport failures.
	defaultMaxBackoff = 30 * time.Second
	// defaultMaxJitter is the default upper bound on cooldown jitter.
	defaultMaxJitter = time.Second
	// maxBackoffShift caps bit shifting to prevent duration overflow.
	maxBackoffShift = 20
	// jitterBytes is the number of random bytes read per jitter draw.
	jitterBytes = 8
)

// NewGate constructs an adaptive AIMD [Gate] from cfg. A nil cfg uses all
// defaults.
func NewGate(cfg *Config) *Gate {

	var c Config
	if cfg != nil {
		c = *cfg
	}

	baseBackoff := positiveDurationOr(c.BaseBackoff, defaultBaseBackoff)
	maxBackoff := max(positiveDurationOr(c.MaxBackoff, defaultMaxBackoff), baseBackoff)

	nowFn := c.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	rng := c.Rand
	if rng == nil {
		rng = rand.Reader
	}

	apiCfg := c.API
	storageCfg := c.Storage
	if c.HalvedStart {
		apiCfg.Initial = max(positiveIntOr(apiCfg.Initial, DefaultAPIInitial)/halveDivisor, 1)
		storageCfg.Initial = max(positiveIntOr(storageCfg.Initial, DefaultStorageInitial)/halveDivisor, 1)
	}

	return &Gate{
		api:               newDomainController(apiCfg, DefaultAPIInitial, DefaultAPIMax),
		storage:           newDomainController(storageCfg, DefaultStorageInitial, DefaultStorageMax),
		quietPeriod:       positiveDurationOr(c.QuietPeriod, DefaultQuietPeriod),
		defaultRetryAfter: positiveDurationOr(c.DefaultRetryAfter, api.DefaultRetryAfterDelay),
		baseBackoff:       baseBackoff,
		maxBackoff:        maxBackoff,
		maxJitter:         normalizeJitter(c.MaxJitter),
		now:               nowFn,
		rand:              rng,
	}
}

// Wait blocks until domain's active cooldown elapses and a concurrency slot
// becomes available. It returns [api.ErrHumanVerification] immediately if
// human verification stopped the gate, or wraps ctx.Err() if canceled.
func (g *Gate) Wait(ctx context.Context, domain api.Domain) error {

	d := g.controllerFor(domain)
	for {
		if g.stopped.Load() {
			return fmt.Errorf("wait %s gate: %w", domain, api.ErrHumanVerification)
		}

		if err := ctx.Err(); err != nil {
			return fmt.Errorf("wait %s gate: %w", domain, err)
		}

		acquired, pauseDelay, ch := g.tryAcquire(d)
		if acquired {
			return nil
		}

		if err := waitNextEvent(ctx, domain, pauseDelay, ch); err != nil {
			return err
		}
	}
}

// Observe releases one concurrency slot in domain and updates AIMD limits,
// cooldown pauses, or human-verification stop state from resp and err.
func (g *Gate) Observe(domain api.Domain, resp *http.Response, err error) {

	d := g.controllerFor(domain)

	if errors.Is(err, api.ErrHumanVerification) {
		d.mu.Lock()
		d.releaseLocked()
		d.mu.Unlock()
		g.StopHumanVerification()

		return
	}

	now := g.now()

	d.mu.Lock()
	d.releaseLocked()
	g.applyObservationLocked(d, now, resp, err)
	d.signalLocked()
	d.mu.Unlock()
}

// StopHumanVerification permanently halts both domains on this [Gate] and
// wakes every blocked waiter so they return [api.ErrHumanVerification].
func (g *Gate) StopHumanVerification() {

	g.stopped.Store(true)

	for _, d := range []*domainController{g.api, g.storage} {
		d.mu.Lock()
		d.signalLocked()
		d.mu.Unlock()
	}
}

// Stopped reports whether human verification has stopped g.
func (g *Gate) Stopped() bool { return g.stopped.Load() }

// Limit returns the current dynamic concurrency limit for domain.
func (g *Gate) Limit(domain api.Domain) int {

	return g.controllerFor(domain).stats().Limit
}

// Stats returns a point-in-time [DomainStats] snapshot for domain.
func (g *Gate) Stats(domain api.Domain) DomainStats {

	return g.controllerFor(domain).stats()
}

// tryAcquire attempts to reserve a slot in d, returning any remaining pause
// delay and the wakeup channel to wait on when not acquired.
func (g *Gate) tryAcquire(d *domainController) (bool, time.Duration, <-chan struct{}) {

	d.mu.Lock()
	defer d.mu.Unlock()

	if g.stopped.Load() {
		return false, 0, d.changed
	}

	delay := d.pauseUntil.Sub(g.now())
	if delay <= 0 && d.inFlight < d.limit {
		d.inFlight++
		return true, 0, nil
	}

	return false, max(delay, 0), d.changed
}

// applyObservationLocked updates d's pacing state from resp and err. Caller
// must hold d.mu.
func (g *Gate) applyObservationLocked(
	d *domainController,
	now time.Time,
	resp *http.Response,
	err error,
) {

	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return
		}

		d.recordTransientLocked(now, g.expBackoff(d.failures+1)+g.jitter())

		return
	}

	if resp == nil {
		return
	}

	if resp.StatusCode == http.StatusTooManyRequests {
		delay := g.retryAfterOrDefault(resp.Header.Get("Retry-After"), now)
		d.recordRateLimitLocked(now, delay+g.jitter())

		return
	}

	if resp.StatusCode == http.StatusServiceUnavailable {
		if delay, ok := api.ParseRetryAfter(resp.Header.Get("Retry-After"), now); ok && delay > 0 {
			d.recordRateLimitLocked(now, delay+g.jitter())
			return
		}
	}

	if resp.StatusCode >= http.StatusInternalServerError {
		d.recordTransientLocked(now, g.expBackoff(d.failures+1)+g.jitter())
		return
	}

	d.recordSuccessLocked(now, g.quietPeriod)
}

// controllerFor selects the controller for domain.
func (g *Gate) controllerFor(domain api.Domain) *domainController {

	if domain == api.DomainStorage {
		return g.storage
	}

	return g.api
}

// retryAfterOrDefault parses Retry-After or falls back to defaultRetryAfter.
func (g *Gate) retryAfterOrDefault(header string, now time.Time) time.Duration {

	if delay, ok := api.ParseRetryAfter(header, now); ok && delay > 0 {
		return delay
	}

	return g.defaultRetryAfter
}

// expBackoff computes BaseBackoff * 2^(attempt-1), capped at MaxBackoff.
func (g *Gate) expBackoff(attempt int) time.Duration {

	shift := min(max(attempt-1, 0), maxBackoffShift)

	delay := g.baseBackoff << uint(shift)
	if delay <= 0 || delay > g.maxBackoff {
		return g.maxBackoff
	}

	return delay
}

// jitter returns a uniform random duration in [0, maxJitter).
func (g *Gate) jitter() time.Duration {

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

// waitNextEvent sleeps until pauseDelay elapses, ch closes, or ctx cancels.
func waitNextEvent(
	ctx context.Context,
	domain api.Domain,
	pauseDelay time.Duration,
	ch <-chan struct{},
) error {

	if pauseDelay > 0 {
		timer := time.NewTimer(pauseDelay)
		defer timer.Stop()

		select {
		case <-timer.C:
			return nil
		case <-ch:
			return nil
		case <-ctx.Done():
			return fmt.Errorf("wait %s gate cooldown: %w", domain, ctx.Err())
		}
	}

	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("wait %s gate slot: %w", domain, ctx.Err())
	}
}

// positiveIntOr returns value when positive, otherwise fallback.
func positiveIntOr(value, fallback int) int {

	if value > 0 {
		return value
	}

	return fallback
}

// positiveDurationOr returns value when positive, otherwise fallback.
func positiveDurationOr(value, fallback time.Duration) time.Duration {

	if value > 0 {
		return value
	}

	return fallback
}

// normalizeJitter translates zero to defaultMaxJitter and negative to zero.
func normalizeJitter(value time.Duration) time.Duration {

	if value < 0 {
		return 0
	}

	if value == 0 {
		return defaultMaxJitter
	}

	return value
}
