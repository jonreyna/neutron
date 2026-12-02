package pgptest

// MessageHandler encrypts and decrypts messages and session keys.
type MessageHandler interface {
	Encrypter
	Decrypter
}
