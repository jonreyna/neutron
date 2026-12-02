package api

// CreateFolderRequest is the request body for
// POST /drive/v2/volumes/{volumeID}/folders.
type CreateFolderRequest struct {
	// ParentLinkID is the destination parent folder link identifier.
	ParentLinkID string `json:"ParentLinkID"`
	// NodeKey is the armored PGP private key generated for the new folder.
	NodeKey string `json:"NodeKey"`
	// NodeHashKey is the armored PGP message encrypting the folder's HMAC
	// hash key.
	NodeHashKey string `json:"NodeHashKey"`
	// NodePassphrase is the armored PGP message encrypting the folder's
	// node key passphrase to the parent folder's key.
	NodePassphrase string `json:"NodePassphrase"`
	// NodePassphraseSignature is the armored detached signature over the
	// node key passphrase.
	NodePassphraseSignature string `json:"NodePassphraseSignature"`
	// SignatureEmail is the signing email address for passphrase and name.
	SignatureEmail string `json:"SignatureEmail"`
	// Name is the armored PGP message encrypting the folder's name.
	Name string `json:"Name"`
	// Hash is the lowercase hex HMAC-SHA256 of the folder's UTF-8 name.
	Hash string `json:"Hash"`
	// XAttr is the optional armored PGP message carrying folder extended
	// attributes such as ModificationTime.
	XAttr string `json:"XAttr,omitempty"`
}
