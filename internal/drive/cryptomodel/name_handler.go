package cryptomodel

// NameHandler encrypts, decrypts, and hashes Proton Drive node names.
type NameHandler interface {
	// EncryptName validates, encrypts, and inline-signs a Drive node name.
	EncryptName(in *EncryptNameInput) (string, error)
	// DecryptName decrypts an armored Drive node name and verifies its
	// inline signature best-effort.
	DecryptName(in *DecryptNameInput) (DecryptedName, error)
	// HashName computes the lowercase hex HMAC-SHA256 lookup hash for name
	// under parentHashKey without normalizing or lowercasing name.
	HashName(name string, parentHashKey []byte) (string, error)
}
