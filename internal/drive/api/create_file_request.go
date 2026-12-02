package api

// CreateFileRequest is the request body for
// POST /drive/v2/volumes/{volumeID}/files.
type CreateFileRequest struct {
	// ParentLinkID is the destination parent folder link identifier.
	ParentLinkID string `json:"ParentLinkID"`
	// Name is the armored PGP message encrypting the filename.
	Name string `json:"Name"`
	// Hash is the lowercase hex HMAC-SHA256 of the filename.
	Hash string `json:"Hash"`
	// MIMEType is the file's MIME content type.
	//nolint:tagliatelle // Proton's wire format requires MIMEType, not MimeType
	MIMEType string `json:"MIMEType"`
	// ClientUID optionally identifies the uploader for draft ownership.
	ClientUID string `json:"ClientUID,omitempty"`
	// IntendedUploadSize is the coarsened upload size for early quota
	// validation, or nil for small files.
	IntendedUploadSize *int64 `json:"IntendedUploadSize"`
	// NodeKey is the armored PGP private key generated for the file.
	NodeKey string `json:"NodeKey"`
	// NodePassphrase is the armored PGP message encrypting NodeKey's
	// passphrase to the parent folder's key.
	NodePassphrase string `json:"NodePassphrase"`
	// NodePassphraseSignature is the armored detached signature over the
	// node passphrase.
	NodePassphraseSignature string `json:"NodePassphraseSignature"`
	// ContentKeyPacket is the base64-encoded OpenPGP PKESK packet wrapping
	// the file's content session key.
	ContentKeyPacket string `json:"ContentKeyPacket"`
	// ContentKeyPacketSignature is the armored detached signature over the
	// raw content session key.
	ContentKeyPacketSignature string `json:"ContentKeyPacketSignature"`
	// SignatureAddress is the signing email address for node signatures.
	SignatureAddress string `json:"SignatureAddress"`
}
