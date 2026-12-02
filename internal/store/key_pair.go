package store

import (
	"fmt"
	"strings"
)

// keyPair holds a validated (dir, name) manifest key pair.
type keyPair struct {
	// dir is the slash-separated relative directory, or "" for root entries.
	dir string
	// name is the non-empty entry name within dir.
	name string
}

// Key encoding constants.
const (
	// keySep separates the relative directory from the entry name in sorted
	// keys. '\x00' sorts before '/' so a directory's direct children stay
	// contiguous and ordered.
	keySep = "\x00"
	// maxKeyLen caps the total encoded key length in bytes.
	maxKeyLen = 64 << 10
	// selfSeg is the rejected current-directory path segment.
	selfSeg = "."
	// parentSeg is the rejected parent-directory path segment.
	parentSeg = ".."
)

// makeKey validates dir and name and returns dir + "\x00" + name.
func makeKey(dir, name string) (string, error) {

	if err := validateDir(dir); err != nil {
		return "", err
	}

	if name == "" || strings.ContainsAny(name, "/\x00") || name == selfSeg || name == parentSeg {
		return "", fmt.Errorf("%w: entry name %q", ErrMalformed, name)
	}

	if len(dir)+1+len(name) > maxKeyLen {
		return "", fmt.Errorf("%w: key exceeds %d bytes", ErrMalformed, maxKeyLen)
	}

	return dir + keySep + name, nil
}

// validateDir checks that dir is either "" (root) or a clean slash-separated
// relative directory with no NUL bytes, leading/trailing slashes or empty
// segments.
func validateDir(dir string) error {

	if dir == "" {
		return nil
	}

	if strings.ContainsRune(dir, '\x00') || strings.HasPrefix(dir, "/") || strings.HasSuffix(dir, "/") {
		return fmt.Errorf("%w: directory path %q", ErrMalformed, dir)
	}

	for seg := range strings.SplitSeq(dir, "/") {
		if seg == "" || seg == selfSeg || seg == parentSeg {
			return fmt.Errorf("%w: directory path %q", ErrMalformed, dir)
		}
	}

	return nil
}

// splitKey parses an encoded key back into its validated (dir, name) pair.
func splitKey(key string) (keyPair, error) {

	dir, name, ok := strings.Cut(key, keySep)
	if !ok {
		return keyPair{}, fmt.Errorf("%w: key missing separator", ErrCorrupt)
	}

	if _, err := makeKey(dir, name); err != nil {
		return keyPair{}, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}

	return keyPair{dir: dir, name: name}, nil
}

// joinRel joins a relative directory and child name with "/".
func joinRel(dir, name string) string {

	if dir == "" {
		return name
	}

	return dir + "/" + name
}

// inSubtree reports whether dir is subtree itself or a descendant directory
// of subtree.
func inSubtree(dir, subtree string) bool {

	if subtree == "" {
		return true
	}

	return dir == subtree || strings.HasPrefix(dir, subtree+"/")
}
