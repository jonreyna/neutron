package walk

import "errors"

// ErrInvalidRoot reports an empty or inaccessible scan root directory.
var ErrInvalidRoot = errors.New("invalid root")

// ErrNotDirectory reports a path that is not a directory.
var ErrNotDirectory = errors.New("not directory")

// ErrInvalidRelDir reports a malformed relative directory path passed to
// [Scanner.ScanDir].
var ErrInvalidRelDir = errors.New("invalid rel dir")

// ErrUnreadable reports a directory that could not be opened or read due to
// permissions.
var ErrUnreadable = errors.New("unreadable")
