package pace

import "sync"

// BufferPool manages size-classed [sync.Pool] buckets for small-file reads,
// 4 MiB streaming blocks, and encrypted block buffers. BufferPool is safe
// for concurrent use.
type BufferPool struct {
	// sizes lists the ascending byte capacities of each size class.
	sizes []int
	// pools holds one sync.Pool per size class storing *[]byte pointers.
	pools []sync.Pool
}

const (
	// class4KiB is the smallest pooled buffer size class.
	class4KiB = 4 << 10
	// class16KiB is the 16 KiB size class.
	class16KiB = 16 << 10
	// class64KiB is the 64 KiB size class.
	class64KiB = 64 << 10
	// class256KiB is the 256 KiB size class.
	class256KiB = 256 << 10
	// class1MiB is the 1 MiB size class.
	class1MiB = 1 << 20
	// class2MiB is the 2 MiB size class.
	class2MiB = 2 << 20
	// class4MiB is the exact 4 MiB Drive plaintext block size class.
	class4MiB = 4 << 20
	// class4MiBPlus64KiB holds encrypted 4 MiB blocks with OpenPGP framing
	// overhead without jumping to an 8 MiB allocation.
	class4MiBPlus64KiB = class4MiB + class64KiB
)

// NewBufferPool constructs a size-classed [BufferPool] covering 4 KiB
// through 4 MiB + 64 KiB.
func NewBufferPool() *BufferPool {

	sizes := []int{
		class4KiB,
		class16KiB,
		class64KiB,
		class256KiB,
		class1MiB,
		class2MiB,
		class4MiB,
		class4MiBPlus64KiB,
	}

	bp := &BufferPool{
		sizes: sizes,
		pools: make([]sync.Pool, len(sizes)),
	}

	for i, sz := range sizes {
		bp.pools[i].New = func() any {
			buf := make([]byte, sz)
			return &buf
		}
	}

	return bp
}

// Get leases a [*Buffer] whose [Buffer.Bytes] has length size from the
// smallest size class that fits. Requests larger than the largest size class
// allocate directly without pooling.
func (p *BufferPool) Get(size int) *Buffer {

	if size <= 0 {
		return &Buffer{}
	}

	class := p.classFor(size)
	if class < 0 {
		buf := make([]byte, size)
		return &Buffer{data: buf}
	}

	raw, ok := p.pools[class].Get().(*[]byte)
	if !ok || raw == nil || cap(*raw) < size {
		buf := make([]byte, p.sizes[class])
		raw = &buf
	}

	return &Buffer{
		raw:   raw,
		data:  (*raw)[:size],
		pool:  p,
		class: class,
	}
}

// classFor returns the smallest size-class index >= size, or -1 if oversize.
func (p *BufferPool) classFor(size int) int {

	for i, sz := range p.sizes {
		if size <= sz {
			return i
		}
	}

	return -1
}

// put returns raw to its size-class pool if its capacity still matches.
func (p *BufferPool) put(class int, raw *[]byte) {

	if class < 0 || class >= len(p.pools) || raw == nil {
		return
	}

	if cap(*raw) != p.sizes[class] {
		return
	}

	*raw = (*raw)[:p.sizes[class]]
	p.pools[class].Put(raw)
}
