package cryptomodel

// MetadataHandler groups model identity, node key, and node name crypto
// operations.
type MetadataHandler interface {
	Identity
	NodeKeyHandler
	NameHandler
}
