package main

// restoreSummary accumulates counters from one "neutron restore" run.
type restoreSummary struct {
	// dirsCreated counts local directories created or verified.
	dirsCreated int64
	// filesRestored counts files downloaded, verified, and written.
	filesRestored int64
	// filesSkipped counts already-complete local files skipped on resume.
	filesSkipped int64
	// bytesRestored counts plaintext bytes written for restored files.
	bytesRestored int64
}
