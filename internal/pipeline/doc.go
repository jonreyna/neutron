// Package pipeline orchestrates Neutron's concurrent directory-by-directory
// sync engine.
//
// Directories are expanded on demand only once their remote Drive folder node
// is known (parents always precede children) using a bounded-memory depth-first
// queue. Each directory's listing from [walk.Scanner] is merged in one sorted
// pass against [store.Store.Scan] to apply sync rules 1 through 4: skipping
// unchanged files without opening them, revising changed files, adopting or
// skipping untracked name conflicts, and re-checking dirty or stale remote
// nodes. Small files are read, hashed, and encrypted ahead of the network
// under a [syncx.Weighted] byte budget, while larger files stream. Quota
// exhaustion and human verification stop the run immediately and flush the
// manifest store.
package pipeline
