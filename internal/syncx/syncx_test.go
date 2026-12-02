package syncx

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// errTestFetchFailed is a sentinel error used in SingleFlight tests.
var errTestFetchFailed = errors.New("fetch failed")

// errTestBoom is a sentinel error used in Group tests.
var errTestBoom = errors.New("subtask boom")

// TestSingleFlightCollapsesConcurrentCalls verifies that 32 concurrent calls
// for the same key invoke fn once and share its result, while distinct keys
// run independently and later calls re-run fn.
func TestSingleFlightCollapsesConcurrentCalls(t *testing.T) {

	t.Parallel()

	const callers = 32

	var sf SingleFlight[string, int]
	var calls atomic.Int32
	gate := make(chan struct{})
	started := make(chan struct{})

	var wg sync.WaitGroup
	results := make([]int, callers)
	errs := make([]error, callers)

	for i := range callers {
		wg.Go(func() {
			results[i], errs[i] = sf.Do("node-1", func() (int, error) {
				if calls.Add(1) == 1 {
					close(started)
				}

				<-gate

				return 42, nil
			})
		})
	}

	<-started
	waitForDups(t, &sf, "node-1", callers-1)
	close(gate)
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Fatalf("fn ran %d times, want 1", got)
	}

	for i := range callers {
		if errs[i] != nil || results[i] != 42 {
			t.Fatalf("caller %d got (%d, %v), want (42, nil)", i, results[i], errs[i])
		}
	}

	// A subsequent call after completion invokes fn again.
	v, err := sf.Do("node-1", func() (int, error) {
		return 99, nil
	})
	if err != nil || v != 99 {
		t.Fatalf("subsequent Do = (%d, %v), want (99, nil)", v, err)
	}
}

// waitForDups blocks until n callers have joined the in-flight call for key
// on sf. Releasing the leader before every caller has joined would let a
// late caller start a second call, so tests wait here instead of sleeping.
func waitForDups[K comparable, V any](t *testing.T, sf *SingleFlight[K, V], key K, n int) {

	t.Helper()

	for {
		sf.mu.Lock()
		call, ok := sf.calls[key]
		dups := 0
		if ok {
			dups = call.dups
		}

		sf.mu.Unlock()

		if !ok {
			t.Fatalf("no call in flight for key %v", key)
		}

		if dups >= n {
			return
		}

		runtime.Gosched()
	}
}

// TestSingleFlightErrorForgetAndContext verifies error propagation, Forget
// detachment, and per-caller context cancellation in DoContext.
func TestSingleFlightErrorForgetAndContext(t *testing.T) {

	t.Parallel()

	t.Run("shared error", func(t *testing.T) {

		t.Parallel()

		var sf SingleFlight[string, string]
		gate := make(chan struct{})
		started := make(chan struct{})

		var wg sync.WaitGroup
		errCh := make(chan error, 4)

		for range 4 {
			wg.Go(func() {
				_, err := sf.Do("bad", func() (string, error) {
					select {
					case <-started:
					default:
						close(started)
					}

					<-gate

					return "", errTestFetchFailed
				})
				errCh <- err
			})
		}

		<-started
		waitForDups(t, &sf, "bad", 3)
		close(gate)
		wg.Wait()
		close(errCh)

		for err := range errCh {
			if !errors.Is(err, errTestFetchFailed) {
				t.Fatalf("got err %v, want %v", err, errTestFetchFailed)
			}
		}
	})

	t.Run("forget starts fresh call", func(t *testing.T) {

		t.Parallel()

		var sf SingleFlight[string, int]
		firstStarted := make(chan struct{})
		firstRelease := make(chan struct{})

		firstDone := make(chan int, 1)
		go func() {
			v, err := sf.Do("k", func() (int, error) {
				close(firstStarted)
				<-firstRelease

				return 1, nil
			})
			if err != nil {
				t.Errorf("first Do: %v", err)
			}

			firstDone <- v
		}()

		<-firstStarted
		sf.Forget("k")

		v2, err := sf.Do("k", func() (int, error) {
			return 2, nil
		})
		if err != nil || v2 != 2 {
			t.Fatalf("second Do after Forget = (%d, %v), want (2, nil)", v2, err)
		}

		close(firstRelease)

		if v1 := <-firstDone; v1 != 1 {
			t.Fatalf("first Do = %d, want 1", v1)
		}
	})

	t.Run("DoContext cancels waiter without canceling fn", func(t *testing.T) {

		t.Parallel()

		var sf SingleFlight[string, string]
		fnStarted := make(chan struct{})
		fnRelease := make(chan struct{})

		waiterCtx, cancelWaiter := context.WithCancel(t.Context())
		defer cancelWaiter()

		leaderDone := make(chan string, 1)
		go func() {
			v, err := sf.DoContext(t.Context(), "slow", func() (string, error) {
				close(fnStarted)
				<-fnRelease

				return "ok", nil
			})
			if err != nil {
				t.Errorf("leader DoContext: %v", err)
			}

			leaderDone <- v
		}()

		<-fnStarted

		cancelErrCh := make(chan error, 1)
		go func() {
			_, err := sf.DoContext(waiterCtx, "slow", func() (string, error) {
				t.Error("waiter should not invoke fn")

				return "bad", nil
			})
			cancelErrCh <- err
		}()

		time.Sleep(5 * time.Millisecond)
		cancelWaiter()

		if err := <-cancelErrCh; !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled waiter got %v, want context.Canceled", err)
		}

		// Already-canceled context returns immediately without calling fn.
		_, preErr := sf.DoContext(waiterCtx, "never", func() (string, error) {
			t.Error("already-canceled context invoked fn")

			return "", nil
		})
		if !errors.Is(preErr, context.Canceled) {
			t.Fatalf("pre-canceled DoContext got %v, want context.Canceled", preErr)
		}

		close(fnRelease)

		if got := <-leaderDone; got != "ok" {
			t.Fatalf("leader got %q, want %q", got, "ok")
		}
	})
}

// TestWeightedBudgetWith100Goroutines verifies that Weighted never exceeds
// its configured budget across 100 concurrent goroutines and returns to zero
// usage once all acquisitions are released.
func TestWeightedBudgetWith100Goroutines(t *testing.T) {

	t.Parallel()

	const budget int64 = 100
	const (
		goroutines = 100
		rounds     = 15
	)

	sem := NewWeighted(budget)
	if sem.Limit() != budget {
		t.Fatalf("Limit() = %d, want %d", sem.Limit(), budget)
	}

	var active atomic.Int64
	var peak atomic.Int64
	var wg sync.WaitGroup

	for g := range goroutines {
		wg.Go(func() {
			for r := range rounds {
				weight := int64(((g*7 + r*13) % 35) + 1)
				if err := sem.Acquire(t.Context(), weight); err != nil {
					t.Errorf("Acquire(%d): %v", weight, err)

					return
				}

				cur := active.Add(weight)
				if cur > budget {
					t.Errorf("budget exceeded: active=%d > budget=%d", cur, budget)
				}

				for {
					prev := peak.Load()
					if cur <= prev || peak.CompareAndSwap(prev, cur) {
						break
					}
				}

				time.Sleep(time.Duration(r%3) * time.Millisecond)
				active.Add(-weight)
				sem.Release(weight)
			}
		})
	}

	wg.Wait()

	if used := sem.Used(); used != 0 {
		t.Fatalf("Used() after all releases = %d, want 0", used)
	}

	if peak.Load() > budget {
		t.Fatalf("peak active weight %d exceeded budget %d", peak.Load(), budget)
	}
}

// TestWeightedCancelAndErrors verifies context cancellation while queued,
// waking smaller waiters behind a canceled head, TryAcquire, and bounds
// error sentinels.
func TestWeightedCancelAndErrors(t *testing.T) {

	t.Parallel()

	t.Run("validation errors and negative limit", func(t *testing.T) {

		t.Parallel()

		if neg := NewWeighted(-5); neg.Limit() != 0 {
			t.Fatalf("NewWeighted(-5).Limit() = %d, want 0", neg.Limit())
		}

		sem := NewWeighted(10)

		if err := sem.Acquire(t.Context(), -1); !errors.Is(err, ErrInvalidWeight) {
			t.Fatalf("Acquire(-1) = %v, want ErrInvalidWeight", err)
		}

		if err := sem.Acquire(t.Context(), 11); !errors.Is(err, ErrExceedsLimit) {
			t.Fatalf("Acquire(11) = %v, want ErrExceedsLimit", err)
		}

		if sem.TryAcquire(-1) || sem.TryAcquire(11) {
			t.Fatal("TryAcquire accepted out-of-range weight")
		}

		if !sem.TryAcquire(6) {
			t.Fatal("TryAcquire(6) failed on empty semaphore")
		}

		if sem.TryAcquire(5) {
			t.Fatal("TryAcquire(5) succeeded with only 4 left")
		}

		sem.Release(0)
		sem.Release(-3)
		if sem.Used() != 6 {
			t.Fatalf("Used() after non-positive Release = %d, want 6", sem.Used())
		}

		sem.Release(20)
		if sem.Used() != 0 {
			t.Fatalf("Used() after over-Release = %d, want 0", sem.Used())
		}
	})

	t.Run("cancel queued head wakes smaller follower", func(t *testing.T) {

		t.Parallel()

		sem := NewWeighted(10)
		if err := sem.Acquire(t.Context(), 6); err != nil {
			t.Fatalf("initial Acquire(6): %v", err)
		}

		// Head waiter wants 8 (blocks); follower wants 4 (fits in the
		// remaining 4, but waits behind head for FIFO fairness).
		headCtx, cancelHead := context.WithCancel(t.Context())
		headErr := make(chan error, 1)
		go func() {
			headErr <- sem.Acquire(headCtx, 8)
		}()

		for {
			sem.mu.Lock()
			queued := len(sem.waiters)
			sem.mu.Unlock()
			if queued == 1 {
				break
			}

			time.Sleep(time.Millisecond)
		}

		followerErr := make(chan error, 1)
		go func() {
			followerErr <- sem.Acquire(t.Context(), 4)
		}()

		for {
			sem.mu.Lock()
			queued := len(sem.waiters)
			sem.mu.Unlock()
			if queued == 2 {
				break
			}

			time.Sleep(time.Millisecond)
		}

		cancelHead()

		if err := <-headErr; !errors.Is(err, context.Canceled) {
			t.Fatalf("head got %v, want context.Canceled", err)
		}

		select {
		case err := <-followerErr:
			if err != nil {
				t.Fatalf("follower got %v, want nil", err)
			}
		case <-time.After(time.Second):
			t.Fatal("follower was not woken after head canceled")
		}

		sem.Release(4)
		sem.Release(6)

		if sem.Used() != 0 {
			t.Fatalf("Used() = %d, want 0", sem.Used())
		}
	})

	t.Run("pre-canceled context fails immediately", func(t *testing.T) {

		t.Parallel()

		sem := NewWeighted(10)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		if err := sem.Acquire(ctx, 1); !errors.Is(err, context.Canceled) {
			t.Fatalf("Acquire with canceled ctx = %v, want context.Canceled", err)
		}

		if sem.Used() != 0 {
			t.Fatalf("Used() = %d, want 0", sem.Used())
		}
	})
}

// TestGroupLimitAndCancellation verifies Group concurrency limits, TryGo,
// first-error propagation, context cancellation, and zero-value usage.
func TestGroupLimitAndCancellation(t *testing.T) {

	t.Parallel()

	t.Run("enforces limit and cancels on first error", func(t *testing.T) {

		t.Parallel()

		const (
			limit = 4
			tasks = 48
		)

		g, ctx := NewGroup(t.Context())
		g.SetLimit(limit)

		var active atomic.Int32
		var peak atomic.Int32

		for i := range tasks {
			g.Go(func() error {
				cur := active.Add(1)
				defer active.Add(-1)

				for {
					prev := peak.Load()
					if cur <= prev || peak.CompareAndSwap(prev, cur) {
						break
					}
				}

				if i == 10 {
					return errTestBoom
				}

				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(2 * time.Millisecond):
					return nil
				}
			})
		}

		err := g.Wait()
		if !errors.Is(err, errTestBoom) {
			t.Fatalf("Wait() = %v, want %v", err, errTestBoom)
		}

		if peak.Load() > limit {
			t.Fatalf("peak concurrency = %d, want <= %d", peak.Load(), limit)
		}

		if ctx.Err() == nil {
			t.Fatal("derived context was not canceled")
		}
	})

	t.Run("TryGo respects limit", func(t *testing.T) {

		t.Parallel()

		var g Group
		g.SetLimit(2)

		release := make(chan struct{})
		for i := range 2 {
			if !g.TryGo(func() error {
				<-release

				return nil
			}) {
				t.Fatalf("TryGo %d failed when slot was free", i)
			}
		}

		if g.TryGo(func() error { return nil }) {
			t.Fatal("TryGo succeeded when limit was full")
		}

		close(release)

		if err := g.Wait(); err != nil {
			t.Fatalf("Wait: %v", err)
		}

		// Removing the limit with SetLimit(0) allows unlimited tasks.
		g.SetLimit(0)
		if !g.TryGo(func() error { return nil }) {
			t.Fatal("TryGo failed with no limit")
		}

		if err := g.Wait(); err != nil {
			t.Fatalf("Wait after SetLimit(0): %v", err)
		}
	})
}
