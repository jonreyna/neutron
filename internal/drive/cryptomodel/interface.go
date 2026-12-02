package cryptomodel

// Interface is the complete Proton Drive cryptographic model abstraction.
// Every implementation must pass cryptomodeltest.Run.
type Interface interface {
	MetadataHandler
	ContentHandler
	RevisionHandler
}
