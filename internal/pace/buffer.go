package pace

// Buffer holds a byte slice leased from a [BufferPool]. Call [Buffer.Release]
// or [Buffer.ClearAndRelease] once finished to return the backing array to
// its size class.
type Buffer struct {
	// raw points to the pooled backing slice header when pooled.
	raw *[]byte
	// data is the caller-visible slice truncated to the requested size.
	data []byte
	// pool owns the backing slice, or nil for unpooled/released buffers.
	pool *BufferPool
	// class is the size-class index inside pool.
	class int
}

// Bytes returns the usable byte slice of the length requested from
// [BufferPool.Get]. Returns nil after [Buffer.Release].
func (b *Buffer) Bytes() []byte {

	if b == nil {
		return nil
	}

	return b.data
}

// Cap returns the capacity of the underlying buffer.
func (b *Buffer) Cap() int {

	if b == nil {
		return 0
	}

	return cap(b.data)
}

// Release returns the backing slice to its [BufferPool]. Calling Release
// more than once is a no-op.
func (b *Buffer) Release() {

	if b == nil || b.pool == nil || b.raw == nil {
		if b != nil {
			b.data = nil
		}

		return
	}

	pool := b.pool
	class := b.class
	raw := b.raw

	b.pool = nil
	b.raw = nil
	b.data = nil

	pool.put(class, raw)
}

// ClearAndRelease zeroes the caller-visible bytes before returning the
// backing slice to its [BufferPool].
func (b *Buffer) ClearAndRelease() {

	if b == nil {
		return
	}

	clear(b.data)
	b.Release()
}
