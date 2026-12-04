package dbustest

import "github.com/jonreyna/neutron/internal/dbus"

// Reply is a fake service's answer to a method call: a method return
// carrying Body, or an error reply when ErrorName is set.
type Reply struct {
	// Signature is the type signature of Body.
	Signature dbus.Signature
	// Body holds one value per complete type in Signature.
	Body []any
	// ErrorName, when set, makes the reply an error with this name, such
	// as org.freedesktop.DBus.Error.UnknownMethod; Signature and Body are
	// then ignored.
	ErrorName string
	// ErrorMessage is the error reply's human-readable message.
	ErrorMessage string
}

// ErrorReply returns an error reply with the given name and message.
func ErrorReply(name, message string) Reply { return Reply{ErrorName: name, ErrorMessage: message} }

// message returns r as the reply to call, sent to the connection named
// destination.
func (r Reply) message(call *dbus.Message, destination string) *dbus.Message {

	m := &dbus.Message{
		Type: dbus.TypeMethodReturn, ReplySerial: call.Serial, Destination: destination, Sender: call.Destination,
		Signature: r.Signature, Body: r.Body,
	}

	if r.ErrorName != "" {
		m.Type, m.ErrorName, m.Signature, m.Body = dbus.TypeError, r.ErrorName, "s", []any{r.ErrorMessage}
	}

	return m
}
