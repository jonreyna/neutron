package main

import "sync/atomic"

// restoreSummary accumulates counters from one "neutron restore" run. Its
// counters are safe to update from concurrent workers.
type restoreSummary struct {
	// dirsCreated counts local directories created or verified.
	dirsCreated atomic.Int64
	// filesRestored counts files downloaded, verified, and written.
	filesRestored atomic.Int64
	// filesSkipped counts already-complete local files skipped on resume.
	filesSkipped atomic.Int64
	// bytesRestored counts plaintext bytes written for restored files.
	bytesRestored atomic.Int64
}
