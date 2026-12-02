package cryptomodel

// RevisionHandler groups revision extended-attribute and manifest crypto
// operations.
type RevisionHandler interface {
	XAttrHandler
	ManifestHandler
}
