package download

import "errors"

// ErrMissingAPI reports that Config.API was nil.
var ErrMissingAPI = errors.New("missing api")

// ErrMissingNodes reports that Config.Nodes was nil.
var ErrMissingNodes = errors.New("missing nodes")

// ErrNotAFile reports an attempt to open a folder or non-file Drive node.
var ErrNotAFile = errors.New("not a file")

// ErrNoActiveRevision reports that the requested file has no active revision.
var ErrNoActiveRevision = errors.New("no active revision")

// ErrInvalidRange reports a negative byte offset passed to [Client.Open].
var ErrInvalidRange = errors.New("invalid range")

// ErrBlockDigestMismatch reports that a downloaded block's SHA-256 digest
// did not match the revision's expected block hash.
var ErrBlockDigestMismatch = errors.New("block digest mismatch")

// ErrInvalidBlockHash reports a malformed base64 or wrong-length block hash
// returned by the server.
var ErrInvalidBlockHash = errors.New("invalid block hash")
