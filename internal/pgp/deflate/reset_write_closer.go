package deflate

import "io"

// resetWriteCloser is a compressor that can be reset to the state a new
// one starts in, writing to a new destination, as [flate.Writer] and
// [zlib.Writer] can.
type resetWriteCloser interface {
	io.WriteCloser
	// Reset discards the compressor's state and makes it write to w.
	Reset(w io.Writer)
}
