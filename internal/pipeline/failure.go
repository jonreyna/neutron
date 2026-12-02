package pipeline

import "github.com/jonreyna/neutron/internal/store"

// Failure describes a permanent folder or file sync error recorded during a
// run after retries are exhausted.
type Failure struct {
	// RelPath is the slash-separated path relative to the sync source root.
	RelPath string
	// Kind indicates whether the failed item was a directory or file.
	Kind store.Kind
	// Err is the underlying failure.
	Err error
}
