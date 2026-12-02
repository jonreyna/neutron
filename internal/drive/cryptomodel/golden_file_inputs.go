package cryptomodel

// GoldenFileInputs holds the captured throwaway keys and encrypted Proton
// Drive node, revision, and block payloads inside a proton-golden
// vector.json. All binary fields are base64 or ASCII-armored text.
type GoldenFileInputs struct {
	// ParentKeyArmored is the locked throwaway parent folder private key.
	ParentKeyArmored string `json:"parent_key_armored"`
	// ParentPassphrase is the plaintext passphrase unlocking
	// ParentKeyArmored (throwaway account only).
	ParentPassphrase string `json:"parent_passphrase"`
	// ParentHashKeyBase64 is the base64 plaintext parent folder HMAC key.
	ParentHashKeyBase64 string `json:"parent_hash_key_base64"`
	// SignerPublicKeyArmored is the throwaway address public key used to
	// verify signatures.
	SignerPublicKeyArmored string `json:"signer_public_key_armored"`
	// NodeKeyArmored is the captured file node private key block.
	NodeKeyArmored string `json:"node_key_armored"`
	// NodePassphraseArmored is the encrypted node passphrase message.
	NodePassphraseArmored string `json:"node_passphrase_armored"`
	// NodePassphraseSignatureArmored is the detached passphrase signature.
	NodePassphraseSignatureArmored string `json:"node_passphrase_signature_armored"`
	// NameArmored is the encrypted node name message.
	NameArmored string `json:"name_armored"`
	// NameHash is the hex HMAC-SHA256 name lookup hash from Proton.
	NameHash string `json:"name_hash"`
	// ContentKeyPacketBase64 is the base64 PKESK content key packet.
	ContentKeyPacketBase64 string `json:"content_key_packet_base64"`
	// ContentKeyPacketSignatureArmored is the optional detached signature
	// over the content session key.
	ContentKeyPacketSignatureArmored string `json:"content_key_packet_signature_armored,omitempty"`
	// XAttrArmored is the optional compressed encrypted XAttr message.
	XAttrArmored string `json:"xattr_armored,omitempty"`
	// ManifestSignatureArmored is the detached manifest signature.
	ManifestSignatureArmored string `json:"manifest_signature_armored"`
	// Blocks holds the captured encrypted blocks in ascending Index order.
	Blocks []GoldenBlock `json:"blocks"`
}
