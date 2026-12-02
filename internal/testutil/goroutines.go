package testutil

import (
	"runtime"
	"testing"
	"time"
)

// Default polling parameters and stack buffer bounds for [CheckGoroutines].
const (
	// goroutineCheckAttempts is the maximum number of checks before failing.
	goroutineCheckAttempts = 30
	// goroutineCheckInterval is the pause between goroutine count retries.
	goroutineCheckInterval = 10 * time.Millisecond
	// initialStackBufSize is the starting buffer for capturing goroutine
	// stack traces on a leak.
	initialStackBufSize = 64 << 10
	// maxStackBufSize caps stack capture growth to 4 MiB.
	maxStackBufSize = 4 << 20
)

// CheckGoroutines records the current goroutine count and registers a
// cleanup on tb that fails if more goroutines remain after the test ends.
// Because the check inspects the process-wide goroutine count, callers
// should not pair it with [testing.T.Parallel].
func CheckGoroutines(tb testing.TB) {

	tb.Helper()

	before := runtime.NumGoroutine()

	tb.Cleanup(func() {
		tb.Helper()
		pollGoroutines(tb, before, goroutineCheckAttempts, goroutineCheckInterval)
	})
}

// pollGoroutines polls [runtime.NumGoroutine] up to attempts times before
// failing tb with a full goroutine stack dump.
func pollGoroutines(tb testing.TB, before, attempts int, interval time.Duration) {

	tb.Helper()

	var after int
	for attempt := range attempts {
		runtime.Gosched()

		after = runtime.NumGoroutine()
		if after <= before {
			return
		}

		if attempt+1 < attempts {
			time.Sleep(interval)
		}
	}

	tb.Errorf(
		"goroutine leak: started with %d, ended with %d\n%s",
		before, after, dumpGoroutines(),
	)
}

// dumpGoroutines returns the formatted stack trace of all live goroutines.
func dumpGoroutines() string {

	size := initialStackBufSize
	for {
		buf := make([]byte, size)
		n := runtime.Stack(buf, true)
		if n < len(buf) || size >= maxStackBufSize {
			return string(buf[:n])
		}

		size *= 2
	}
}
