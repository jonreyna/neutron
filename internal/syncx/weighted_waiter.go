package syncx

// weightedWaiter represents one goroutine queued in [Weighted.Acquire].
type weightedWaiter struct {
	// n is the weight requested by this waiter.
	n int64
	// ready closes once the waiter has been granted its weight.
	ready chan struct{}
}
