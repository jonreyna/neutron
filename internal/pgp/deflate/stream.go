package deflate

// stream is a compressor kept in a pool between calls to [Compress]. It
// always writes to its own redirect, which points at the calling
// Compress's buffer only during the call, so an idle stream holds no
// caller's output.
type stream struct {
	// w compresses into target.
	w resetWriteCloser
	// target forwards w's output to the current call's buffer.
	target redirect
}
