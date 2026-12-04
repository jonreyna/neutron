package keyring

// encryptedSecret is a secret as it crosses the bus: AES-128-CBC
// ciphertext and the IV it was encrypted with.
type encryptedSecret struct {
	// iv is the random initialization vector, sent as the secret's
	// parameters.
	iv []byte
	// ciphertext is the padded, encrypted secret.
	ciphertext []byte
}
