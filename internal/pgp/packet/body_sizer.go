package packet

// bodySizer is a packet that knows its body length before writing it, so
// [AppendFormat] can write the header first and append the body in place
// instead of building the body apart and copying it. The data packets
// implement it, since their bodies can be megabytes.
type bodySizer interface {
	// bodyLen returns the length AppendBody will append.
	bodyLen() int
}
