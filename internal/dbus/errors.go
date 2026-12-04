package dbus

import "errors"

// ErrNoSessionBus reports that neither DBUS_SESSION_BUS_ADDRESS nor
// XDG_RUNTIME_DIR gives a session bus to connect to.
var ErrNoSessionBus = errors.New("no session bus")

// ErrUnsupportedAddress reports a bus address with no unix:path or
// unix:abstract transport, the only ones this package dials.
var ErrUnsupportedAddress = errors.New("unsupported address")

// ErrAuthRejected reports that the bus refused SASL EXTERNAL
// authentication.
var ErrAuthRejected = errors.New("auth rejected")

// ErrBadSignature reports a type signature that isn't valid D-Bus, or one
// this package doesn't implement.
var ErrBadSignature = errors.New("bad signature")

// ErrMalformed reports a message that doesn't follow the wire format:
// bad padding, a length past the end, a missing header field, or a value
// that doesn't match its signature.
var ErrMalformed = errors.New("malformed")

// ErrTooLarge reports a message, array or nesting depth over the limits in
// the D-Bus specification.
var ErrTooLarge = errors.New("too large")

// ErrTypeMismatch reports a Go value that can't be encoded as the D-Bus
// type its signature names.
var ErrTypeMismatch = errors.New("type mismatch")

// ErrClosed reports a call or wait on a connection that has closed.
var ErrClosed = errors.New("closed")
