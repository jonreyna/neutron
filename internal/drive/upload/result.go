package upload

import (
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/drive/nodes"
)

// Result describes one committed upload.
type Result struct {
	// Node is the file node after the commit, with ActiveRevisionID set to
	// RevisionID. It is also stored in the node cache.
	Node nodes.Node
	// RevisionID is the committed (now active) revision.
	RevisionID string
	// Size is the plaintext size in bytes.
	Size int64
	// EncryptedSize is the total size in bytes of the uploaded encrypted
	// blocks.
	EncryptedSize int64
	// Blocks is the number of uploaded blocks; zero for an empty file.
	Blocks int
	// SHA1 is the lowercase hex SHA-1 digest of the plaintext, as recorded
	// in the revision's XAttr.
	SHA1 string
	// Writer identifies the tool, crypto model, and writer format version
	// that produced the revision.
	Writer cryptomodel.WriterIdentity
}
