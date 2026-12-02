package api

// RenameLinkRequest is the request body for
// PUT /drive/v2/volumes/{volumeID}/links/{linkID}/rename.
type RenameLinkRequest struct {
	// Name is the armored PGP message encrypting the new filename.
	Name string `json:"Name"`
	// Hash is the lowercase hex HMAC-SHA256 of the new name under the
	// parent folder's hash key.
	Hash string `json:"Hash"`
	// NameSignatureEmail is the email address that signed Name.
	NameSignatureEmail string `json:"NameSignatureEmail"`
	// OriginalHash is the node's previous name hash for race detection.
	OriginalHash string `json:"OriginalHash"`
}
