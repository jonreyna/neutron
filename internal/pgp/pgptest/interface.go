package pgptest

// Interface is an OpenPGP implementation under test.
type Interface interface {
	KeyHandler
	MessageHandler
	SignatureHandler
}
