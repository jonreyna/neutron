package pgptest

// keyComponentFacts is what a key vector states about a primary key or
// subkey.
type keyComponentFacts struct {
	// Fingerprint is the fingerprint in uppercase hex.
	Fingerprint string `json:"fingerprint"`
	// Version is the key version.
	Version int `json:"version"`
	// Algorithm is the public key algorithm ID.
	Algorithm int `json:"algorithm"`
	// Flags are the key flags, when the vector states them.
	Flags *int `json:"flags"`
	// Valid says whether a self-signature binds the component, when the
	// vector states it.
	Valid *bool `json:"valid"`
}
