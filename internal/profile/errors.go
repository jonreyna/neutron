package profile

import "errors"

// ErrInvalidName reports a profile name that isn't one path segment of
// letters, digits, '.', '-', and '_', or that starts with '.'.
var ErrInvalidName = errors.New("invalid name")

// ErrNoHome reports that neither XDG_STATE_HOME nor HOME gives an absolute
// directory to keep state in.
var ErrNoHome = errors.New("no home")

// ErrNoSession reports a profile without a session file, which means
// neutron login hasn't been run for it. It wraps [fs.ErrNotExist].
var ErrNoSession = errors.New("no session")

// ErrSessionNotPrivate reports a session file that group or others can
// read.
var ErrSessionNotPrivate = errors.New("session not private")

// ErrLocked reports that another neutron process already holds the exclusive
// lock for this profile.
var ErrLocked = errors.New("locked")
