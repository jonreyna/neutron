package api

// MoveLinkRequest is the request body for
// PUT /drive/v2/volumes/{volumeID}/links/{linkID}/move.
type MoveLinkRequest struct {
	// ParentLinkID is the destination parent folder link identifier.
	ParentLinkID string `json:"ParentLinkID"`
	// Name is the armored PGP message encrypting the name to the new
	// parent's key.
	Name string `json:"Name"`
	// Hash is the lowercase hex HMAC-SHA256 of the name under the new
	// parent's hash key.
	Hash string `json:"Hash"`
	// OriginalHash is the node's previous name hash for conflict detection.
	OriginalHash string `json:"OriginalHash"`
	// NodePassphrase is the armored PGP message re-encrypting the node key
	// passphrase to the new parent's key.
	NodePassphrase string `json:"NodePassphrase"`
	// NodePassphraseSignature is the optional armored detached signature
	// over the node passphrase.
	NodePassphraseSignature string `json:"NodePassphraseSignature,omitempty"`
	// NameSignatureEmail is the email address that signed Name.
	NameSignatureEmail string `json:"NameSignatureEmail"`
	// SignatureEmail is the optional email address that signed
	// NodePassphraseSignature.
	SignatureEmail string `json:"SignatureEmail,omitempty"`
}
