package pipeline

import (
	"github.com/jonreyna/neutron/internal/store"
	"github.com/jonreyna/neutron/internal/walk"
)

// Observer receives optional callbacks during a [Runner.Run] execution for
// progress reporting, skip reports, and deletion passes. Callbacks may be
// invoked concurrently from multiple workers.
type Observer struct {
	// OnSkip is called for every skipped local filesystem entry.
	OnSkip func(entry walk.SkippedEntry)
	// OnExclude is called for every excluded local entry.
	OnExclude func(entry walk.ExcludedEntry)
	// OnFailure is called for every permanent folder or file failure.
	OnFailure func(failure Failure)
	// OnDeleted is called for every tracked store record absent locally and
	// not newly excluded.
	OnDeleted func(relDir, name string, rec store.Record)
	// OnUploaded is called after each new file upload or revision commits.
	OnUploaded func(relPath, nodeID, sha1Hex string)
}
