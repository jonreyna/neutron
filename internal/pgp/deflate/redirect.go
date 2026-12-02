package deflate

import "io"

// redirect is an [io.Writer] that forwards to dst, which can be changed
// between writes.
type redirect struct {
	// dst receives the writes. It is nil while the owning stream is idle.
	dst io.Writer
}

// Write writes p to dst.
func (r *redirect) Write(p []byte) (int, error) { return r.dst.Write(p) } //nolint:wrapcheck // a pass-through
