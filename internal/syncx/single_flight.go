package syncx

import (
	"context"
	"fmt"
	"sync"
)

// SingleFlight collapses concurrent calls sharing the same key into a single
// execution of fn, returning the same result and error to every caller that
// joined while fn was in flight. The zero value is ready for use.
type SingleFlight[K comparable, V any] struct {
	// mu guards calls.
	mu sync.Mutex
	// calls tracks keys that currently have an in-flight call.
	calls map[K]*flightCall[V]
}

// Do executes fn once for key while any concurrent calls for key wait for
// that same result. Once fn returns, a later call for key invokes fn again.
func (sf *SingleFlight[K, V]) Do(key K, fn func() (V, error)) (V, error) {

	call, leader := sf.acquire(key)
	if !leader {
		<-call.done

		return call.val, call.err
	}

	sf.runCall(key, call, fn)

	return call.val, call.err
}

// DoContext behaves like [SingleFlight.Do] but returns ctx.Err() if ctx is
// canceled before the shared call completes. Canceling one caller's
// context does not cancel fn for other callers sharing the same key.
func (sf *SingleFlight[K, V]) DoContext(ctx context.Context, key K, fn func() (V, error)) (V, error) {

	if err := ctx.Err(); err != nil {
		var zero V

		return zero, fmt.Errorf("syncx: wait for singleflight: %w", err)
	}

	call, leader := sf.acquire(key)
	if leader {
		go sf.runCall(key, call, fn)
	}

	select {
	case <-call.done:
		return call.val, call.err
	case <-ctx.Done():
		var zero V

		return zero, fmt.Errorf("syncx: wait for singleflight: %w", ctx.Err())
	}
}

// Forget removes key from the in-flight map so future callers execute fn
// rather than waiting on the current call.
func (sf *SingleFlight[K, V]) Forget(key K) {

	sf.mu.Lock()
	delete(sf.calls, key)
	sf.mu.Unlock()
}

// acquire returns the active call for key, creating one and returning
// leader=true when no call is currently in flight.
func (sf *SingleFlight[K, V]) acquire(key K) (*flightCall[V], bool) {

	sf.mu.Lock()
	defer sf.mu.Unlock()

	if sf.calls == nil {
		sf.calls = make(map[K]*flightCall[V])
	}

	if existing, ok := sf.calls[key]; ok {
		existing.dups++

		return existing, false
	}

	call := &flightCall[V]{done: make(chan struct{})}
	sf.calls[key] = call

	return call, true
}

// runCall executes fn, stores its result on call, removes key if call is
// still the registered entry, and closes call.done.
func (sf *SingleFlight[K, V]) runCall(key K, call *flightCall[V], fn func() (V, error)) {

	defer func() {
		sf.mu.Lock()
		if sf.calls[key] == call {
			delete(sf.calls, key)
		}

		sf.mu.Unlock()
		close(call.done)
	}()

	call.val, call.err = fn()
}
