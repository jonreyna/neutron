package main

import "github.com/jonreyna/neutron/internal/pipeline"

// syncOptions holds the parsed and validated options for "neutron sync".
type syncOptions struct {
	// profile selects the named profile directory and optional config file.
	profile string
	// source is the cleaned absolute local source directory path.
	source string
	// dest is the cleaned remote Drive path under /my-files.
	dest string
	// excludes holds repeatable --exclude patterns.
	excludes stringSliceFlag
	// excludeFrom is an optional file path containing exclude patterns.
	excludeFrom string
	// onChangeRaw is the raw --on-change flag value.
	onChangeRaw string
	// onConflictRaw is the raw --on-conflict flag value.
	onConflictRaw string
	// onChange is the parsed ChangePolicy.
	onChange pipeline.ChangePolicy
	// onConflict is the parsed ConflictPolicy.
	onConflict pipeline.ConflictPolicy
	// deleteItems moves locally deleted tracked items to Proton Drive trash.
	deleteItems bool
	// maxDelete caps items trashed per run before aborting the delete pass.
	maxDelete int
	// concurrencyFolders caps concurrent folder workers.
	concurrencyFolders int
	// concurrencyFiles caps concurrent file upload workers.
	concurrencyFiles int
	// concurrencyBlocks caps concurrent storage block workers.
	concurrencyBlocks int
	// maxBufferBytes caps prepared and streaming bytes in flight.
	maxBufferBytes int64
	// verifySample verifies this percentage (0..100) of files uploaded in
	// this sync run.
	verifySample float64
	// dryRun walks and reports without writing remotely or mutating store.
	dryRun bool
	// skipReportPath optionally writes skipped/failed items as JSONL.
	skipReportPath string
	// bench prints throughput and memory metrics after the run.
	bench bool
	// apiURL overrides Proton's API base URL for offline tests.
	apiURL string
}
