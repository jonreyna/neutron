package dbustest

import "github.com/jonreyna/neutron/internal/dbus"

// HandlerFunc answers one method call sent to the fake bus for anything
// but the bus itself. It runs on the goroutine that reads the caller's
// connection, so calls from one connection are answered in order.
type HandlerFunc func(call *dbus.Message) Reply
