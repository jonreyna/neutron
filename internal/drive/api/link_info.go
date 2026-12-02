package api

// LinkInfo carries the common encrypted metadata for a Drive link (folder or
// file) in v2 link responses.
type LinkInfo struct {
	// LinkID is the link identifier within its volume.
	LinkID string `json:"LinkID"`
	// Type distinguishes folders, files, and albums.
	Type LinkType `json:"Type"`
	// ParentLinkID is the parent folder's link ID, or empty for the root.
	ParentLinkID string `json:"ParentLinkID"`
	// State is the lifecycle state of the link.
	State LinkState `json:"State"`
	// CreateTime is the link creation timestamp in Unix seconds.
	CreateTime int64 `json:"CreateTime"`
	// ModifyTime is the server-side modification timestamp in Unix seconds.
	ModifyTime int64 `json:"ModifyTime"`
	// TrashTime is the trash timestamp in Unix seconds, or nil if untrashed.
	TrashTime *int64 `json:"TrashTime"`
	// Name is the armored PGP message encrypting the node's filename.
	Name string `json:"Name"`
	// NameHash is the hex HMAC-SHA256 of the name under the parent hash key.
	NameHash string `json:"NameHash"`
	// NodeKey is the armored PGP private key belonging to this node.
	NodeKey string `json:"NodeKey"`
	// NodePassphrase is the armored PGP message encrypting NodeKey's
	// passphrase to the parent key.
	NodePassphrase string `json:"NodePassphrase"`
	// NodePassphraseSignature is the armored detached signature over the
	// node passphrase.
	NodePassphraseSignature string `json:"NodePassphraseSignature"`
	// SignatureEmail is the address email used to sign node crypto fields.
	SignatureEmail string `json:"SignatureEmail"`
	// NameSignatureEmail is the address email used to sign Name.
	NameSignatureEmail string `json:"NameSignatureEmail"`
}
