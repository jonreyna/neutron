package pipeline

import "errors"

// ErrMissingBackend reports a nil [Config.Backend].
var ErrMissingBackend = errors.New("missing backend")

// ErrMissingScanner reports a nil [Config.Scanner].
var ErrMissingScanner = errors.New("missing scanner")

// ErrMissingStore reports a nil [Config.Store].
var ErrMissingStore = errors.New("missing store")

// ErrMissingSource reports an empty [Config.Source] when opening local files.
var ErrMissingSource = errors.New("missing source")
