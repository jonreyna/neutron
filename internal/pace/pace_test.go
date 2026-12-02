package pace_test

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive"
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/drivetest"
	"github.com/jonreyna/neutron/internal/pace"
)

// fakeClock is a concurrency-safe deterministic clock for AIMD tests.
type fakeClock struct {
	// mu protects cur.
	mu sync.Mutex
	// cur is the current simulated timestamp.
	cur time.Time
}

// newFakeClock initializes a fakeClock at a fixed UTC instant.
func newFakeClock() *fakeClock {

	return &fakeClock{cur: time.Date(2026, time.December, 2, 12, 0, 0, 0, time.UTC)}
}

// now returns the current simulated time.
func (c *fakeClock) now() time.Time {

	c.mu.Lock()
	t := c.cur
	c.mu.Unlock()

	return t
}

// advance moves the simulated clock forward by d.
func (c *fakeClock) advance(d time.Duration) {

	c.mu.Lock()
	c.cur = c.cur.Add(d)
	c.mu.Unlock()
}

// TestGateImplementsDriveInterface checks that *pace.Gate satisfies
// drive.GateInterface.
func TestGateImplementsDriveInterface(t *testing.T) {

	t.Parallel()

	var g drive.GateInterface = pace.NewGate(nil)
	if err := g.Wait(t.Context(), api.DomainAPI); err != nil {
		t.Fatalf("GateInterface.Wait: %v", err)
	}

	g.Observe(api.DomainAPI, &http.Response{StatusCode: http.StatusOK}, nil)
}

// TestTen429sPauseAndHalveOnce verifies that ten HTTP 429 responses with
// Retry-After: 2 pause the domain for 2 seconds and halve concurrency only
// once during that cooldown window, without affecting the other domain.
func TestTen429sPauseAndHalveOnce(t *testing.T) {

	t.Parallel()

	clk := newFakeClock()
	g := pace.NewGate(&pace.Config{
		MaxJitter: -1,
		Now:       clk.now,
	})

	ctx := t.Context()
	if got := g.Limit(api.DomainAPI); got != pace.DefaultAPIInitial {
		t.Fatalf("initial API limit = %d, want %d", got, pace.DefaultAPIInitial)
	}

	// Acquire 10 concurrent slots in DomainAPI.
	for range 10 {
		if err := g.Wait(ctx, api.DomainAPI); err != nil {
			t.Fatalf("Wait: %v", err)
		}
	}

	resp429 := &http.Response{
		StatusCode: http.StatusTooManyRequests,
		Header:     http.Header{"Retry-After": {"2"}},
	}
	for range 10 {
		g.Observe(api.DomainAPI, resp429, nil)
	}

	stats := g.Stats(api.DomainAPI)
	wantPause := clk.now().Add(2 * time.Second)
	if !stats.PausedUntil.Equal(wantPause) {
		t.Fatalf("PausedUntil = %v, want %v", stats.PausedUntil, wantPause)
	}

	if stats.Limit != pace.DefaultAPIInitial/2 {
		t.Fatalf("API limit after 10x 429 = %d, want %d (halved once)", stats.Limit, pace.DefaultAPIInitial/2)
	}

	if stats.RateLimits != 10 {
		t.Fatalf("RateLimits = %d, want 10", stats.RateLimits)
	}

	if got := g.Limit(api.DomainStorage); got != pace.DefaultStorageInitial {
		t.Fatalf("Storage limit changed to %d, want %d", got, pace.DefaultStorageInitial)
	}

	// DomainAPI stays paused before the 2s deadline.
	shortCtx, cancel := context.WithTimeout(ctx, 25*time.Millisecond)
	t.Cleanup(cancel)
	if err := g.Wait(shortCtx, api.DomainAPI); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Wait during 2s cooldown = %v, want context.DeadlineExceeded", err)
	}

	// After the 2s cooldown expires, Wait succeeds immediately.
	clk.advance(2 * time.Second)
	if err := g.Wait(ctx, api.DomainAPI); err != nil {
		t.Fatalf("Wait after 2s cooldown: %v", err)
	}

	// A fresh 429 in a new cooldown window halves concurrency again (6 -> 3).
	g.Observe(api.DomainAPI, resp429, nil)
	if got := g.Limit(api.DomainAPI); got != pace.DefaultAPIInitial/4 {
		t.Fatalf("API limit after second cooldown 429 = %d, want %d", got, pace.DefaultAPIInitial/4)
	}
}

// TestRealWallClock429Pause verifies real wall-clock pausing on Retry-After: 2.
func TestRealWallClock429Pause(t *testing.T) {

	t.Parallel()

	g := pace.NewGate(&pace.Config{MaxJitter: -1})
	ctx := t.Context()

	for range 10 {
		if err := g.Wait(ctx, api.DomainStorage); err != nil {
			t.Fatalf("Wait: %v", err)
		}
	}

	resp429 := &http.Response{
		StatusCode: http.StatusTooManyRequests,
		Header:     http.Header{"Retry-After": {"2"}},
	}
	start := time.Now()
	for range 10 {
		g.Observe(api.DomainStorage, resp429, nil)
	}

	if got := g.Limit(api.DomainStorage); got != pace.DefaultStorageInitial/2 {
		t.Fatalf("Storage limit = %d, want %d", got, pace.DefaultStorageInitial/2)
	}

	if err := g.Wait(ctx, api.DomainStorage); err != nil {
		t.Fatalf("Wait after 2s pause: %v", err)
	}

	elapsed := time.Since(start)
	g.Observe(api.DomainStorage, &http.Response{StatusCode: http.StatusOK}, nil)

	if elapsed < 1900*time.Millisecond {
		t.Fatalf("domain resumed after %v, want >= 2s", elapsed)
	}
}

// TestRetryAfterFallbackAnd503 checks default 10s fallback on missing
// Retry-After, 503 with Retry-After halving, and 503 without Retry-After
// exponential backoff.
func TestRetryAfterFallbackAnd503(t *testing.T) {

	t.Parallel()

	clk := newFakeClock()
	g := pace.NewGate(&pace.Config{
		MaxJitter: -1,
		Now:       clk.now,
	})
	ctx := t.Context()

	if err := g.Wait(ctx, api.DomainAPI); err != nil {
		t.Fatalf("Wait: %v", err)
	}

	g.Observe(api.DomainAPI, &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{}}, nil)
	if got := g.Stats(api.DomainAPI).PausedUntil; !got.Equal(clk.now().Add(10 * time.Second)) {
		t.Fatalf("default 429 PausedUntil = %v, want +10s", got)
	}

	clk.advance(10 * time.Second)
	if err := g.Wait(ctx, api.DomainAPI); err != nil {
		t.Fatalf("Wait: %v", err)
	}

	// 503 with Retry-After pauses and halves concurrency (6 -> 3).
	g.Observe(api.DomainAPI, &http.Response{
		StatusCode: http.StatusServiceUnavailable,
		Header:     http.Header{"Retry-After": {"3"}},
	}, nil)
	if got := g.Limit(api.DomainAPI); got != 3 {
		t.Fatalf("limit after 503 Retry-After = %d, want 3", got)
	}

	clk.advance(3 * time.Second)
	if err := g.Wait(ctx, api.DomainAPI); err != nil {
		t.Fatalf("Wait: %v", err)
	}

	// 503 without Retry-After backs off exponentially without halving limit.
	g.Observe(api.DomainAPI, &http.Response{StatusCode: http.StatusServiceUnavailable, Header: http.Header{}}, nil)
	if got := g.Limit(api.DomainAPI); got != 3 {
		t.Fatalf("limit after 503 without Retry-After = %d, want 3", got)
	}

	if got := g.Stats(api.DomainAPI).PausedUntil; !got.Equal(clk.now().Add(500 * time.Millisecond)) {
		t.Fatalf("503 backoff PausedUntil = %v, want +500ms", got)
	}
}

// TestQuietRecoveryAdditiveIncrease verifies concurrency recovers +1 after
// 30s with no 429/5xx and at least 2*limit completed requests, up to Max.
func TestQuietRecoveryAdditiveIncrease(t *testing.T) {

	t.Parallel()

	clk := newFakeClock()
	g := pace.NewGate(&pace.Config{
		API:         pace.DomainConfig{Initial: 6, Min: 1, Max: 8},
		QuietPeriod: 30 * time.Second,
		MaxJitter:   -1,
		Now:         clk.now,
	})
	ctx := t.Context()
	okResp := &http.Response{StatusCode: http.StatusOK}

	// 11 completions before 30s does not increase.
	for range 11 {
		if err := g.Wait(ctx, api.DomainAPI); err != nil {
			t.Fatalf("Wait: %v", err)
		}

		g.Observe(api.DomainAPI, okResp, nil)
		clk.advance(2 * time.Second)
	}

	if got := g.Limit(api.DomainAPI); got != 6 {
		t.Fatalf("limit before 30s = %d, want 6", got)
	}

	// Advance past 30s and complete the 12th request (2*6): 6 -> 7.
	clk.advance(10 * time.Second)
	if err := g.Wait(ctx, api.DomainAPI); err != nil {
		t.Fatalf("Wait: %v", err)
	}

	g.Observe(api.DomainAPI, okResp, nil)
	if got := g.Limit(api.DomainAPI); got != 7 {
		t.Fatalf("limit after quiet period + 2*6 completions = %d, want 7", got)
	}

	// A 502 mid-window resets the quiet timer and counter.
	clk.advance(25 * time.Second)
	if err := g.Wait(ctx, api.DomainAPI); err != nil {
		t.Fatalf("Wait: %v", err)
	}

	g.Observe(api.DomainAPI, &http.Response{StatusCode: http.StatusBadGateway}, nil)
	clk.advance(10 * time.Second)

	for range 13 {
		if err := g.Wait(ctx, api.DomainAPI); err != nil {
			t.Fatalf("Wait: %v", err)
		}

		g.Observe(api.DomainAPI, okResp, nil)
	}

	if got := g.Limit(api.DomainAPI); got != 7 {
		t.Fatalf("limit before new 30s quiet window = %d, want 7", got)
	}

	clk.advance(30 * time.Second)
	if err := g.Wait(ctx, api.DomainAPI); err != nil {
		t.Fatalf("Wait: %v", err)
	}

	g.Observe(api.DomainAPI, okResp, nil)
	if got := g.Limit(api.DomainAPI); got != 8 {
		t.Fatalf("limit after second quiet recovery = %d, want 8", got)
	}

	// Further quiet completions never exceed Max (8).
	clk.advance(60 * time.Second)
	for range 20 {
		if err := g.Wait(ctx, api.DomainAPI); err != nil {
			t.Fatalf("Wait: %v", err)
		}

		g.Observe(api.DomainAPI, okResp, nil)
	}

	if got := g.Limit(api.DomainAPI); got != 8 {
		t.Fatalf("limit exceeded Max: got %d, want 8", got)
	}
}

// TestHalvedStart verifies HalvedStart halves initial limits for post-CAPTCHA
// runs.
func TestHalvedStart(t *testing.T) {

	t.Parallel()

	g := pace.NewGate(&pace.Config{HalvedStart: true})
	if got := g.Limit(api.DomainAPI); got != pace.DefaultAPIInitial/2 {
		t.Fatalf("HalvedStart API limit = %d, want %d", got, pace.DefaultAPIInitial/2)
	}

	if got := g.Limit(api.DomainStorage); got != pace.DefaultStorageInitial/2 {
		t.Fatalf("HalvedStart Storage limit = %d, want %d", got, pace.DefaultStorageInitial/2)
	}
}

// TestHumanVerificationStopsGate verifies direct Observe and end-to-end
// drivetest Code 9001 responses both stop the gate immediately and wake
// blocked waiters.
func TestHumanVerificationStopsGate(t *testing.T) {

	t.Parallel()

	clk := newFakeClock()
	g := pace.NewGate(&pace.Config{MaxJitter: -1, Now: clk.now})
	ctx := t.Context()

	// Put DomainStorage into a 60s cooldown and park a waiter on it.
	if err := g.Wait(ctx, api.DomainStorage); err != nil {
		t.Fatalf("Wait(storage): %v", err)
	}

	g.Observe(api.DomainStorage, &http.Response{
		StatusCode: http.StatusTooManyRequests,
		Header:     http.Header{"Retry-After": {"60"}},
	}, nil)

	waiterErr := make(chan error, 1)
	go func() {
		waiterErr <- g.Wait(ctx, api.DomainStorage)
	}()

	// Trigger human verification on DomainAPI.
	if err := g.Wait(ctx, api.DomainAPI); err != nil {
		t.Fatalf("Wait(api): %v", err)
	}

	g.Observe(api.DomainAPI, &http.Response{StatusCode: http.StatusUnprocessableEntity}, api.ErrHumanVerification)

	if !g.Stopped() {
		t.Fatal("Gate.Stopped() = false after ErrHumanVerification")
	}

	select {
	case err := <-waiterErr:
		if !errors.Is(err, api.ErrHumanVerification) {
			t.Fatalf("blocked storage waiter err = %v, want ErrHumanVerification", err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked waiter did not wake immediately on human verification")
	}

	if err := g.Wait(ctx, api.DomainAPI); !errors.Is(err, api.ErrHumanVerification) {
		t.Fatalf("subsequent Wait(api) err = %v, want ErrHumanVerification", err)
	}

	// End-to-end against drivetest FaultHumanVerification.
	srv := drivetest.New(nil)
	t.Cleanup(srv.Close)
	fault := drivetest.FaultHumanVerification("", 1)
	srv.AddFault(&fault)

	e2eGate := pace.NewGate(&pace.Config{MaxJitter: -1})
	client := srv.Client(&api.ClientConfig{Gate: e2eGate})

	if _, err := client.MyFiles(ctx); !errors.Is(err, api.ErrHumanVerification) {
		t.Fatalf("MyFiles(FaultHumanVerification) err = %v, want ErrHumanVerification", err)
	}

	if !e2eGate.Stopped() {
		t.Fatal("e2eGate.Stopped() = false after Code 9001 from drivetest")
	}

	reqsBefore := len(srv.Requests())
	if _, err := client.MyFiles(ctx); !errors.Is(err, api.ErrHumanVerification) {
		t.Fatalf("second MyFiles after CAPTCHA err = %v, want ErrHumanVerification", err)
	}

	if len(srv.Requests()) != reqsBefore {
		t.Fatalf("second request hit server after human verification stop (%d -> %d)", reqsBefore, len(srv.Requests()))
	}
}

// TestConcurrentSlotBoundUnderRace exercises 32 concurrent workers pacing
// through Gate under -race while limits dynamically halve and recover.
func TestConcurrentSlotBoundUnderRace(t *testing.T) {

	t.Parallel()

	g := pace.NewGate(&pace.Config{
		API:               pace.DomainConfig{Initial: 8, Min: 2, Max: 12},
		QuietPeriod:       5 * time.Millisecond,
		DefaultRetryAfter: 5 * time.Millisecond,
		MaxJitter:         -1,
	})
	ctx := t.Context()

	var (
		wg       sync.WaitGroup
		active   atomic.Int32
		maxSeen  atomic.Int32
		okResp   = &http.Response{StatusCode: http.StatusOK}
		rateResp = &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{}}
	)

	for i := range 32 {
		wg.Go(func() {
			for j := range 10 {
				if err := g.Wait(ctx, api.DomainAPI); err != nil {
					t.Errorf("worker %d iter %d Wait: %v", i, j, err)
					return
				}

				cur := active.Add(1)
				for {
					prev := maxSeen.Load()
					if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
						break
					}
				}

				active.Add(-1)
				if i == 0 && j == 2 {
					g.Observe(api.DomainAPI, rateResp, nil)
					continue
				}

				g.Observe(api.DomainAPI, okResp, nil)
			}
		})
	}

	wg.Wait()

	if got := maxSeen.Load(); got > 12 {
		t.Fatalf("max concurrent slots seen = %d, exceeded MaxLimit 12", got)
	}

	if got := g.Stats(api.DomainAPI).InFlight; got != 0 {
		t.Fatalf("final InFlight = %d, want 0", got)
	}
}

// TestBufferPoolSizeClassesAndConcurrency verifies every size class,
// oversize allocation, idempotent Release, ClearAndRelease zeroing, and
// concurrent safety under -race.
func TestBufferPoolSizeClassesAndConcurrency(t *testing.T) {

	t.Parallel()

	pool := pace.NewBufferPool()

	tests := []struct {
		name    string
		size    int
		wantCap int
	}{
		{name: "zero", size: 0, wantCap: 0},
		{name: "negative", size: -5, wantCap: 0},
		{name: "1 byte", size: 1, wantCap: 4 << 10},
		{name: "exact 4 KiB", size: 4 << 10, wantCap: 4 << 10},
		{name: "4 KiB plus 1", size: (4 << 10) + 1, wantCap: 16 << 10},
		{name: "exact 1 MiB", size: 1 << 20, wantCap: 1 << 20},
		{name: "exact 4 MiB", size: 4 << 20, wantCap: 4 << 20},
		{name: "4 MiB encrypted", size: (4 << 20) + 4096, wantCap: (4 << 20) + (64 << 10)},
		{name: "oversize 5 MiB", size: 5 << 20, wantCap: 5 << 20},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			buf := pool.Get(tc.size)
			wantLen := max(tc.size, 0)
			if len(buf.Bytes()) != wantLen {
				t.Fatalf("len(Bytes()) = %d, want %d", len(buf.Bytes()), wantLen)
			}

			if buf.Cap() != tc.wantCap {
				t.Fatalf("Cap() = %d, want %d", buf.Cap(), tc.wantCap)
			}

			buf.ClearAndRelease()
			buf.Release()
			if buf.Bytes() != nil {
				t.Fatal("Bytes() non-nil after Release")
			}
		})
	}

	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			for _, sz := range []int{128, 32 << 10, 512 << 10, 4 << 20} {
				buf := pool.Get(sz)
				b := buf.Bytes()
				mark := byte(i & 0xff)
				b[0] = mark
				b[len(b)-1] = mark
				buf.ClearAndRelease()
			}
		})
	}

	wg.Wait()
}
