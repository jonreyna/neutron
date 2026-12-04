package keyring

import "errors"

// ErrUnavailable reports that there's no Secret Service to talk to: no
// session bus, or no service on it, as on a headless server or before
// the desktop session starts.
var ErrUnavailable = errors.New("unavailable")

// ErrNoDefaultCollection reports a Secret Service with no default
// collection to keep new secrets in.
var ErrNoDefaultCollection = errors.New("no default collection")

// ErrNotFound reports that no secret is stored for the profile.
var ErrNotFound = errors.New("not found")

// ErrDismissed reports that the user dismissed the prompt to unlock the
// keyring.
var ErrDismissed = errors.New("dismissed")

// errBadReply reports a Secret Service reply whose values don't have the
// types the API specifies.
var errBadReply = errors.New("bad reply")

// errBadSecret reports an encrypted secret that doesn't decrypt: a bad
// IV, length or padding.
var errBadSecret = errors.New("bad secret")

// errBadPublicKey reports a Diffie-Hellman public key outside the range
// that makes a safe shared secret.
var errBadPublicKey = errors.New("bad public key")
