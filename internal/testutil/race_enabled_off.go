//go:build !race

package testutil

// RaceEnabled reports whether the race detector is on. Tests that bound
// allocations with [AllocatedBytes] skip under it, since it changes what
// allocates: [sync.Pool] drops items at random, and the compiler stops
// eliding the temporary in [slices.Grow], so every grow allocates twice.
const RaceEnabled = false
