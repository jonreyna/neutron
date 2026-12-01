package packet

// Interface is a parsed OpenPGP packet. Every packet type in this package
// implements it with a pointer receiver.
type Interface interface {
	// Tag returns the packet's Packet Type ID.
	Tag() Tag
	// AppendBody appends the packet body, without a header, to b. It
	// fails if a field can't be encoded, such as an unsupported version.
	AppendBody(b []byte) ([]byte, error)
}
