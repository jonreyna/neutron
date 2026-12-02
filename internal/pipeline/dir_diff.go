package pipeline

import "github.com/jonreyna/neutron/internal/store"

// dirDiff holds the result of merging one scanned directory's sorted entries
// against the sorted manifest records from [store.Store.Scan].
type dirDiff struct {
	// dirs pairs each accepted local subdirectory with its optional manifest
	// record.
	dirs []matchedDir
	// files pairs each accepted local file with its optional manifest record.
	files []matchedFile
	// nowExcluded counts previously tracked records whose names are now
	// excluded.
	nowExcluded int64
	// deleted lists tracked records absent locally and not excluded.
	deleted []store.Entry
}
