package api

// KeyFlags is the bitmask describing trust and usage status for a Proton
// account key.
type KeyFlags int

const (
	// KeyFlagNotCompromised indicates signatures made by the key can be
	// trusted.
	KeyFlagNotCompromised KeyFlags = 1 << iota
	// KeyFlagNotObsolete indicates the key may be used for new encryption.
	KeyFlagNotObsolete
)
