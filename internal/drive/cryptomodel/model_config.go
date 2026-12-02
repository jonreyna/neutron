package cryptomodel

import (
	"io"
	"time"
)

// ModelConfig configures the OpenPGP Drive crypto [Model]. Zero fields use
// production defaults ([crypto/rand.Reader], [time.Now], AEAD enabled for
// file content).
type ModelConfig struct {
	// Rand supplies cryptographic randomness. Defaults to
	// [crypto/rand.Reader].
	Rand io.Reader
	// Now returns the current UTC timestamp for key generation and
	// signatures. Defaults to [time.Now].
	Now func() time.Time
	// LegacyMode forces v1 non-AEAD writes (v3 PKESK + v1 SEIPD) even for
	// new files. Production writes leave this false.
	LegacyMode bool
}
