package report

import "time"

// BenchMetrics carries timing, rate-limit, and memory figures printed when
// --bench is enabled.
type BenchMetrics struct {
	// Elapsed is the wall-clock duration of the sync run.
	Elapsed time.Duration
	// RateLimits is the total number of HTTP 429 / Retry-After 503 responses.
	RateLimits int64
	// PeakHeapBytes is the peak runtime HeapAlloc observed at summary time.
	PeakHeapBytes uint64
}
