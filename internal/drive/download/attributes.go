package download

import "time"

// Attributes holds the decrypted extended attributes and fallback timestamps
// of a Proton Drive file or folder node.
type Attributes struct {
	// NodeID is the Drive link identifier.
	NodeID string
	// RevisionID is the file's active revision identifier, or empty for
	// folders.
	RevisionID string
	// Size is the plaintext size in bytes from XAttr when HasSize is true.
	Size int64
	// HasSize reports whether XAttr included a plaintext size.
	HasSize bool
	// EncryptedSize is the revision's server-reported encrypted size.
	EncryptedSize int64
	// ModTime is the file or folder modification timestamp. When XAttr omits
	// ModificationTime, ModTime falls back to the node's server ModifyTime
	// (or CreateTime if ModifyTime is zero).
	ModTime time.Time
	// ModTimeFromXAttr reports whether ModTime came from XAttr rather than
	// the server timestamp fallback.
	ModTimeFromXAttr bool
	// SHA1 is the lowercase hex plaintext SHA-1 digest from XAttr, if any.
	SHA1 string
	// BlockSizes holds the plaintext sizes of each block from XAttr, if any.
	BlockSizes []int64
	// HasXAttr reports whether an encrypted XAttr payload was present and
	// decoded.
	HasXAttr bool
	// XAttrVerifyErr records best-effort inline signature verification status
	// for XAttr.
	XAttrVerifyErr error
}
