package upload

import "errors"

// ErrMissingAPI reports a nil API client in [Config].
var ErrMissingAPI = errors.New("missing api")

// ErrMissingNodes reports a nil node store in [Config].
var ErrMissingNodes = errors.New("missing nodes")

// ErrFileChanged reports that a local file's size or modification time
// changed while it was being read for upload. The caller retries it later.
var ErrFileChanged = errors.New("file changed")

// ErrNotRegularFile reports an upload source that is not a regular file
// (a directory, device, pipe, or socket).
var ErrNotRegularFile = errors.New("not regular file")

// ErrTooLarge reports a file passed to [Client.Prepare] that is larger than
// [BlockSize]; such files stream through [Client.Upload].
var ErrTooLarge = errors.New("too large")

// ErrNotFile reports a revision upload whose target node is not a file.
var ErrNotFile = errors.New("not file")

// ErrDeleteFailed reports a delete_multiple response that did not delete a
// leftover or rolled-back draft link.
var ErrDeleteFailed = errors.New("delete failed")
