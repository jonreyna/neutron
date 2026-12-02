package store

import "fmt"

// Kind identifies whether a manifest record describes a file or a directory.
type Kind uint8

// Record kinds stored on disk.
const (
	// KindFile is a regular file.
	KindFile Kind = 1
	// KindDir is a directory.
	KindDir Kind = 2
)

// String returns the canonical name of k.
func (k Kind) String() string {

	switch k {
	case KindFile:
		return "file"
	case KindDir:
		return "dir"
	default:
		return fmt.Sprintf("kind(%d)", k)
	}
}

// valid reports whether k is a known record kind.
func (k Kind) valid() bool {
	return k == KindFile || k == KindDir
}
