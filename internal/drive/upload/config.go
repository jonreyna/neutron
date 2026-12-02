package upload

import (
	"log/slog"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/drive/nodes"
)

// Config configures a [Client]. API and Nodes are required; zero values
// elsewhere use the defaults documented on each field.
type Config struct {
	// API sends Proton Drive requests through the pacing gate.
	API *api.Client
	// Nodes resolves parent folders and files, supplies their unlocked keys
	// and the signing address, and caches newly uploaded files.
	Nodes *nodes.Store
	// Crypto encrypts keys, names, blocks, XAttr, and manifests. Defaults to
	// cryptomodel.New(nil).
	Crypto cryptomodel.Interface
	// ClientUID identifies this client's drafts to Proton. The sync tool
	// passes a value it keeps across runs, so a draft left behind by a
	// crashed run is recognized as its own and deleted on the next create.
	// Defaults to a random value per [Client].
	ClientUID string
	// Tool is the neutron version and short git revision recorded in each
	// [Result]'s writer identity. Empty records "unknown".
	Tool string
	// EncryptAhead is the number of encrypted blocks a streaming upload may
	// hold ahead of the network. Defaults to [DefaultEncryptAhead].
	EncryptAhead int
	// BatchSize is the number of blocks per storage URL request. Defaults to
	// [DefaultBatchSize].
	BatchSize int
	// InFlight is the number of blocks of one file sent to storage at once.
	// Defaults to [DefaultInFlight].
	InFlight int
	// Logger receives past-tense debug records of drafts, commits, and
	// rollbacks. Defaults to discarding them.
	Logger *slog.Logger
}
