// Package syncx provides zero-dependency concurrency primitives used across
// neutron: [SingleFlight] for deduplicating concurrent work by key,
// [Weighted] for a context-aware byte-budget semaphore, and [Group] for
// running bounded concurrent tasks that cancel on the first error.
package syncx
