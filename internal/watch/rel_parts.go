package watch

import "path"

// relParts holds a slash-separated relative path split into parent directory
// and entry basename.
type relParts struct {
	// dir is the slash-separated parent directory (empty for root).
	dir string
	// name is the entry basename.
	name string
}

// splitRelPath splits a slash-separated relative path into parent directory
// and basename.
func splitRelPath(rel string) relParts {

	clean := path.Clean(rel)
	dir := path.Dir(clean)
	if dir == "." {
		dir = ""
	}

	return relParts{dir: dir, name: path.Base(clean)}
}
