// Package dbus is a small D-Bus client: enough of the wire protocol to call
// methods on the session bus and wait for signals, written with the
// standard library only.
//
// [Dial] connects to a bus address such as the one [SessionBusAddress]
// returns, authenticates with SASL EXTERNAL (the caller's Unix user ID),
// and says Hello. [Conn.Call] sends a method call and waits for its reply,
// and [Conn.WaitSignal] waits for a signal that [Conn.AddMatch] asked the
// bus to route here. A [Conn] is safe for concurrent use: one goroutine
// reads every message and hands replies to their callers.
//
// Values travel as Go types chosen by their D-Bus signature: byte, bool,
// int16, uint16, int32, uint32, int64, uint64, float64, string,
// [ObjectPath], [Signature] and [Variant]. An array of bytes is a []byte,
// a dictionary is a map[any]any (map[string]string and map[string]Variant
// are also accepted when encoding), and any other array or struct is an
// []any. Unix file descriptors (type h) aren't supported.
//
// [ReadMessage] and [Message.Append] are the wire format alone, which the
// fake bus in package dbustest uses to stand in for a real one in tests.
// Every length, nesting depth and padding byte is checked against the
// limits in the D-Bus specification before anything is allocated for it.
package dbus
