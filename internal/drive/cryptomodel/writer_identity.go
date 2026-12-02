package cryptomodel

// WriterIdentity identifies the neutron binary, crypto model, and writer
// format version that produced an uploaded file revision.
type WriterIdentity struct {
	// Tool is the neutron version and short git revision from build info.
	Tool string `json:"tool"`
	// Model is the crypto model ID (for example "openpgp-v1.5").
	Model string `json:"model"`
	// Format is the integer writer format version, bumped whenever output
	// bytes change.
	Format int `json:"format"`
}
