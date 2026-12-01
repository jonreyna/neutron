package armor

// Header is one armor header line, "Key: Value", such as
// "Comment: exported by proton".
type Header struct {
	// Key is the header name, without the colon.
	Key string
	// Value is the text after the colon and space.
	Value string
}
