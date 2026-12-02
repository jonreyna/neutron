package syncx

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// Weighted is a FIFO weighted semaphore for enforcing a fixed budget such as
// an in-flight byte ceiling across concurrent goroutines.
type Weighted struct {
	// mu guards cur and waiters.
	mu sync.Mutex
	// limit is the maximum total weight that can be held simultaneously.
	limit int64
	// cur is the weight currently held.
	cur int64
	// waiters holds queued acquisitions in FIFO order.
	waiters []*weightedWaiter
}

// ErrInvalidWeight reports a negative weight passed to [Weighted.Acquire].
var ErrInvalidWeight = errors.New("syncx: negative weight")

// ErrExceedsLimit reports an acquisition larger than the semaphore's limit.
var ErrExceedsLimit = errors.New("syncx: weight exceeds semaphore limit")

// NewWeighted returns a [Weighted] semaphore with the given maximum budget.
// Negative limits are clamped to zero.
func NewWeighted(limit int64) *Weighted {

	if limit < 0 {
		limit = 0
	}

	return &Weighted{limit: limit}
}

// Acquire blocks until weight n is available or ctx is canceled. Requests
// are served in FIFO order so large acquisitions are not starved by smaller
// ones.
func (w *Weighted) Acquire(ctx context.Context, n int64) error {

	if err := w.validateWeight(n); err != nil {
		return err
	}

	w.mu.Lock()
	if err := ctx.Err(); err != nil {
		w.mu.Unlock()

		return fmt.Errorf("syncx: acquire weight: %w", err)
	}

	if w.limit-w.cur >= n && len(w.waiters) == 0 {
		w.cur += n
		w.mu.Unlock()

		return nil
	}

	waiter := &weightedWaiter{
		n:     n,
		ready: make(chan struct{}),
	}

	w.waiters = append(w.waiters, waiter)
	w.mu.Unlock()

	return w.awaitWaiter(ctx, waiter)
}

// TryAcquire acquires weight n without blocking if enough budget is
// immediately available and no earlier waiter is queued.
func (w *Weighted) TryAcquire(n int64) bool {

	if n < 0 || n > w.limit {
		return false
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	if w.limit-w.cur < n || len(w.waiters) > 0 {
		return false
	}

	w.cur += n

	return true
}

// Release returns weight n to the semaphore and wakes any queued waiters in
// FIFO order whose requests now fit within the remaining budget.
func (w *Weighted) Release(n int64) {

	if n <= 0 {
		return
	}

	w.mu.Lock()
	if n >= w.cur {
		w.cur = 0
	} else {
		w.cur -= n
	}

	w.notifyWaiters()
	w.mu.Unlock()
}

// Limit returns the maximum budget configured on w.
func (w *Weighted) Limit() int64 {
	return w.limit
}

// Used returns the weight currently held on w.
func (w *Weighted) Used() int64 {

	w.mu.Lock()
	used := w.cur
	w.mu.Unlock()

	return used
}

// validateWeight checks that n is within [0, w.limit].
func (w *Weighted) validateWeight(n int64) error {

	if n < 0 {
		return ErrInvalidWeight
	}

	if n > w.limit {
		return ErrExceedsLimit
	}

	return nil
}

// awaitWaiter waits until waiter is granted its weight or ctx is canceled.
func (w *Weighted) awaitWaiter(ctx context.Context, waiter *weightedWaiter) error {

	select {
	case <-ctx.Done():
		return w.cancelWaiter(ctx, waiter)
	case <-waiter.ready:
		return nil
	}
}

// cancelWaiter handles ctx cancellation for waiter, returning weight if
// Release already woke waiter concurrently, or removing it from the queue.
func (w *Weighted) cancelWaiter(ctx context.Context, waiter *weightedWaiter) error {

	w.mu.Lock()

	select {
	case <-waiter.ready:
		// Release already transferred waiter.n to us; give it back.
		w.cur -= waiter.n
		w.notifyWaiters()
		w.mu.Unlock()

		return fmt.Errorf("syncx: acquire weight: %w", ctx.Err())
	default:
	}

	w.removeWaiter(waiter)
	w.notifyWaiters()
	w.mu.Unlock()

	return fmt.Errorf("syncx: acquire weight: %w", ctx.Err())
}

// removeWaiter deletes waiter from w.waiters while preserving FIFO order.
func (w *Weighted) removeWaiter(target *weightedWaiter) {

	for i, waiter := range w.waiters {
		if waiter == target {
			copy(w.waiters[i:], w.waiters[i+1:])
			w.waiters[len(w.waiters)-1] = nil
			w.waiters = w.waiters[:len(w.waiters)-1]

			return
		}
	}
}

// notifyWaiters wakes queued waiters from the front while the remaining
// budget covers the head waiter's request. Caller must hold w.mu.
func (w *Weighted) notifyWaiters() {

	woken := 0
	for woken < len(w.waiters) {
		head := w.waiters[woken]
		if w.limit-w.cur < head.n {
			break
		}

		w.cur += head.n
		close(head.ready)
		w.waiters[woken] = nil
		woken++
	}

	if woken == 0 {
		return
	}

	remaining := copy(w.waiters, w.waiters[woken:])
	clear(w.waiters[remaining:])
	w.waiters = w.waiters[:remaining]
}
