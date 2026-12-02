package nodes

import (
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
)

// Node is a decrypted Proton Drive folder or file link.
type Node struct {
	// ID is the unique link identifier within the volume.
	ID string
	// ParentID is the parent folder's link identifier, or empty for root.
	ParentID string
	// Type distinguishes folders, files, and albums.
	Type api.LinkType
	// State is the lifecycle state of the link.
	State api.LinkState
	// Name is the decrypted UTF-8 filename.
	Name string
	// NameHash is the wire HMAC-SHA256 hash stored on the server.
	NameHash string
	// NameVerifyErr records best-effort inline signature verification status
	// for Name.
	NameVerifyErr error
	// KeyVerifyErr records best-effort detached signature verification
	// status for the node passphrase.
	KeyVerifyErr error
	// HashKeyVerifyErr records best-effort inline signature verification
	// status for a folder's NodeHashKey.
	HashKeyVerifyErr error
	// CreateTime is the server-side creation timestamp.
	CreateTime time.Time
	// ModifyTime is the server-side modification timestamp.
	ModifyTime time.Time
	// TrashTime is the trash timestamp, or zero when the node is not trashed.
	TrashTime time.Time
	// MIMEType is the file's media type, empty for folders.
	MIMEType string
	// TotalEncryptedSize is the total encrypted size across revisions.
	TotalEncryptedSize int64
	// ActiveRevisionID is the file's active revision ID, or empty if none.
	ActiveRevisionID string
	// ActiveRevisionEncryptedSize is the active revision's encrypted size.
	ActiveRevisionEncryptedSize int64
	// XAttr is the armored extended attributes message for the folder or
	// active file revision, if present.
	XAttr string
	// ContentKeyPacket is the base64 PKESK packet wrapping the file's
	// content session key.
	ContentKeyPacket string
	// ContentKeyPacketSignature is the armored detached signature over the
	// content session key.
	ContentKeyPacketSignature string
	// SignatureEmail is the signing email address for node key material.
	SignatureEmail string
	// NameSignatureEmail is the signing email address for Name.
	NameSignatureEmail string
}

// IsFolder reports whether n is a folder link.
func (n *Node) IsFolder() bool { return n.Type == api.LinkTypeFolder }

// IsFile reports whether n is a file link.
func (n *Node) IsFile() bool { return n.Type == api.LinkTypeFile }
