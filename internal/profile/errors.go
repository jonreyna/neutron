package profile

import "errors"

// ErrInvalidName reports a profile name that isn't one path segment of
// letters, digits, '.', '-', and '_', or that starts with '.'.
var ErrInvalidName = errors.New("invalid name")

// ErrNoHome reports that neither XDG_STATE_HOME nor HOME gives an absolute
// directory to keep state in.
var ErrNoHome = errors.New("no home")

// ErrNoSession reports a profile with no session to read: no session
// file, and none in its secret store, which means neutron login hasn't
// been run for it. It wraps [fs.ErrNotExist].
var ErrNoSession = errors.New("no session")

// ErrSessionNotPrivate reports a session file that group or others can
// read.
var ErrSessionNotPrivate = errors.New("session not private")

// ErrNoSecretStore reports a request to keep the session in an OS secret
// store for a profile that has none.
var ErrNoSecretStore = errors.New("no secret store")

// ErrLocked reports that another neutron process already holds the exclusive
// lock for this profile.
var ErrLocked = errors.New("locked")
