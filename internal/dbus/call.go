package dbus

// Call is a method call to make with [Conn.Call].
type Call struct {
	// Destination is the bus name of the service, such as
	// org.freedesktop.secrets.
	Destination string
	// Path is the object to call the method on.
	Path ObjectPath
	// Interface is the method's interface, such as
	// org.freedesktop.Secret.Service.
	Interface string
	// Member is the method name.
	Member string
	// Signature is the type signature of Args, empty for none.
	Signature Signature
	// Args holds one value per complete type in Signature.
	Args []any
}
