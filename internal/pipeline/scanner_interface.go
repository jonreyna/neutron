package pipeline

import "github.com/jonreyna/neutron/internal/walk"

// ScannerInterface scans one local directory on demand. [*walk.Scanner]
// implements this interface.
type ScannerInterface interface {
	// ScanDir reads the single directory at slash-separated relative path
	// relDir ("" for root) and partitions its entries.
	ScanDir(relDir string) (walk.DirResult, error)
}
