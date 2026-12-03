package download

import "github.com/jonreyna/neutron/internal/drive/api"

// readPlan holds the selected block slice, initial plaintext byte skip, and
// remaining byte count for a range read.
type readPlan struct {
	// blocks holds the minimal ordered block list overlapping the read range.
	blocks []api.BlockInfo
	// skip is the number of leading plaintext bytes to discard from blocks[0].
	skip int64
	// remaining is the maximum bytes to deliver, or unboundedLength (-1).
	remaining int64
}
