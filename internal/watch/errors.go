package watch

import "errors"

// ErrMissingSource reports an empty [Config.Source].
var ErrMissingSource = errors.New("missing source")

// ErrMissingStore reports a nil [Config.Store].
var ErrMissingStore = errors.New("missing store")

// ErrMissingBackend reports a nil [Config.Backend].
var ErrMissingBackend = errors.New("missing backend")
