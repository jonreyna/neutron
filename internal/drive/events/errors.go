package events

import "errors"

// ErrMissingAPI reports that Config.API was nil.
var ErrMissingAPI = errors.New("missing api")

// ErrMissingNodes reports that Config.Nodes was nil.
var ErrMissingNodes = errors.New("missing nodes")
