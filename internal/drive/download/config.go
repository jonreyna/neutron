package download

import (
	"log/slog"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/drive/nodes"
)

// Config configures a [Client]. API and Nodes are required.
type Config struct {
	// API sends Proton Drive v2 revision and storage download requests.
	API *api.Client
	// Nodes supplies decrypted nodes, unlocked node keys, volume IDs, and
	// verification keyrings.
	Nodes *nodes.Store
	// Crypto decrypts content keys, XAttr, and blocks, and verifies revision
	// manifests. Defaults to cryptomodel.New(nil).
	Crypto cryptomodel.Interface
	// PageSize sets the block page size requested from GetRevision. Defaults
	// to [DefaultPageSize].
	PageSize int
	// RequireCompressedXAttr rejects uncompressed XAttr messages unless the
	// caller opens with [cryptomodel.QuirkUncompressedXAttr].
	RequireCompressedXAttr bool
	// Logger records past-tense diagnostic events. Defaults to discarding.
	Logger *slog.Logger
}
