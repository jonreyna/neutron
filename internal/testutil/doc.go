// Package testutil provides small test helpers shared across neutron's
// test suites: [CheckGoroutines] for detecting leaked goroutines,
// [AllocatedBytes] for bounding how much memory a call allocates (with
// [RaceEnabled] to skip bounds the race detector skews), and fixture
// builders for writing temporary directory trees.
package testutil
