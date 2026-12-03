package download

import "github.com/jonreyna/neutron/internal/drive/api"

// blockSpan pairs one revision block with its expected plaintext byte range
// when XAttr.BlockSizes is known.
type blockSpan struct {
	// info holds the wire block index, expected hash, and storage download
	// token/URL.
	info api.BlockInfo
	// start is the inclusive plaintext byte offset of this block.
	start int64
	// end is the exclusive plaintext byte offset of this block.
	end int64
}
