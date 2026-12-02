package testutil

import "runtime"

// AllocatedBytes returns the average number of heap bytes allocated by
// one call of f, over runs calls after one warm-up call. It reads the
// process-wide allocation counter, so the calling test must not run in
// parallel with others; a top-level test without t.Parallel runs alone.
// Unlike [testing.AllocsPerRun], which counts allocations, it measures
// their size, which is what a bound on copies of a large buffer needs.
func AllocatedBytes(runs int, f func()) uint64 {

	f()

	var before, after runtime.MemStats

	runtime.ReadMemStats(&before)

	for range runs {
		f()
	}

	runtime.ReadMemStats(&after)

	return (after.TotalAlloc - before.TotalAlloc) / uint64(max(runs, 1))
}
