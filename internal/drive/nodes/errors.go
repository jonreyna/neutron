package nodes

import "errors"

// ErrMissingAPI reports a nil API client in [Config].
var ErrMissingAPI = errors.New("missing api")

// ErrMissingKeyrings reports nil account keyrings in [Config].
var ErrMissingKeyrings = errors.New("missing keyrings")

// ErrInvalidPath reports a malformed Drive path passed to [Store.Resolve].
var ErrInvalidPath = errors.New("invalid path")

// ErrNotFolder reports an operation that requires a folder node when the
// target link is not a folder.
var ErrNotFolder = errors.New("not folder")

// ErrHierarchyLoop reports a cycle in parent link references returned by the
// Drive server.
var ErrHierarchyLoop = errors.New("hierarchy loop")

// ErrMissingHashKey reports a folder link that lacks an unlocked HMAC name
// hash key.
var ErrMissingHashKey = errors.New("missing hash key")
