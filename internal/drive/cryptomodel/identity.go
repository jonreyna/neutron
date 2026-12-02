package cryptomodel

// Identity reports a crypto model's stable model identifier and monotonic
// writer format version.
type Identity interface {
	// ModelID returns the crypto model identifier (for example
	// "openpgp-v1.5").
	ModelID() string
	// WriterFormatVersion returns the integer writer version bumped
	// whenever output bytes change.
	WriterFormatVersion() int
}
