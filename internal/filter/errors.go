package filter

import "errors"

// ErrInvalidName reports a file or folder name rejected by Proton Drive's
// cross-client name rules.
var ErrInvalidName = errors.New("invalid name")

// ErrInvalidPattern reports a syntactically malformed exclude pattern.
var ErrInvalidPattern = errors.New("invalid pattern")
