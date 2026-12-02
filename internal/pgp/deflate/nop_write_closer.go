package deflate

import "io"

// nopWriteCloser is a writer whose Close does nothing, for uncompressed
// data.
type nopWriteCloser struct {
	io.Writer
}

// Close does nothing.
func (nopWriteCloser) Close() error { return nil }
