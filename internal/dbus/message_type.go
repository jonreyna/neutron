package dbus

// MessageType is the kind of a D-Bus message, the second octet of its
// header.
type MessageType byte

// The message types.
const (
	// TypeInvalid is the zero value, never sent.
	TypeInvalid MessageType = iota
	// TypeMethodCall calls a method on an object.
	TypeMethodCall
	// TypeMethodReturn returns a method call's results.
	TypeMethodReturn
	// TypeError reports that a method call failed.
	TypeError
	// TypeSignal announces an event to every connection that matched it.
	TypeSignal
)

// FlagNoReplyExpected marks a method call whose caller won't wait for a
// reply.
const FlagNoReplyExpected byte = 0x1
