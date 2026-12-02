// Package nodes manages Proton Drive volume discovery, decrypted node
// metadata, unlocked node keys, path resolution, folder listing, and folder
// creation.
//
// It follows ProtonDriveApps/sdk client/js/src/internal/nodes at the pinned
// tag recorded in docs/parity.md. Decrypted nodes and their unlocked keys are
// kept in a bounded LRU cache (2,048 entries by default), and concurrent
// cache misses or path resolutions share a single in-flight request via
// [syncx.SingleFlight].
package nodes
