//go:build linux

package term

// lineResult is what one background line read returned.
type lineResult struct {
	// line is the line without its trailing newline or carriage return.
	line []byte
	// err is the read error, or nil.
	err error
}
