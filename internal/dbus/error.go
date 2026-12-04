package dbus

// Error is an error reply from a D-Bus peer, such as
// org.freedesktop.Secret.Error.NoSuchObject.
type Error struct {
	// Name is the error name from the reply's header.
	Name string
	// Message is the reply's first string argument, if it had one.
	Message string
}

// Error returns the error name and message.
func (e *Error) Error() string {

	if e.Message == "" {
		return e.Name
	}

	return e.Name + ": " + e.Message
}
