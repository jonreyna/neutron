package upload

// manifest collects the per-block data a commit needs, in block index order.
type manifest struct {
	// digests are the raw SHA-256 digests of each encrypted block.
	digests [][]byte
	// sizes are the plaintext block sizes; non-nil even when empty, so an
	// empty file's XAttr carries BlockSizes: [].
	sizes []int64
	// encryptedSize is the total ciphertext size in bytes.
	encryptedSize int64
}

// newManifest returns an empty manifest with room for n blocks.
func newManifest(n int) *manifest {
	return &manifest{digests: make([][]byte, 0, n), sizes: make([]int64, 0, n)}
}

// add appends b, which must be the next block in index order.
func (m *manifest) add(b *pendingBlock) {

	m.digests = append(m.digests, b.block.Digest)
	m.sizes = append(m.sizes, b.size)
	m.encryptedSize += int64(len(b.block.Ciphertext))
}
