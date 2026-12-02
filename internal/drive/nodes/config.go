package nodes

import (
	"log/slog"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
)

// Config configures a [Store]. API and Keyrings are required; zero values
// for other fields use sensible defaults.
type Config struct {
	// API is the Proton Drive v2 API client used for network calls.
	API *api.Client
	// Crypto is the cryptographic model used to encrypt and decrypt node
	// metadata and keys. Nil defaults to cryptomodel.New(nil).
	Crypto cryptomodel.Interface
	// Keyrings holds the unlocked user and address OpenPGP keyrings.
	Keyrings *account.Keyrings
	// CacheCapacity bounds the number of decrypted nodes retained in the
	// LRU cache. Non-positive values default to DefaultCacheCapacity.
	CacheCapacity int
	// Logger receives structured past-tense diagnostic events. Nil discards
	// logs.
	Logger *slog.Logger
}
