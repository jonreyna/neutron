package upload

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/drive/nodes"
)

// Client uploads files and file revisions to one Proton Drive volume. It is
// safe for concurrent use; each call uploads one file.
type Client struct {
	// api sends Drive requests.
	api *api.Client
	// nodes supplies parent and file keys and caches uploaded files.
	nodes *nodes.Store
	// crypto encrypts keys, names, blocks, XAttr, and manifests.
	crypto cryptomodel.Interface
	// clientUID identifies this client's drafts.
	clientUID string
	// tool is recorded in each result's writer identity.
	tool string
	// encryptAhead caps encrypted blocks held ahead of the network.
	encryptAhead int
	// batchSize is the number of blocks per storage URL request.
	batchSize int
	// inFlight caps concurrent block POSTs per file.
	inFlight int
	// logger records past-tense debug events.
	logger *slog.Logger
	// buffers pools BlockSize plaintext buffers for streaming reads.
	buffers sync.Pool
}

const (
	// BlockSize is Proton Drive's plaintext block size: 4 MiB.
	BlockSize = 4 << 20
	// DefaultEncryptAhead is the default [Config.EncryptAhead].
	DefaultEncryptAhead = 8
	// DefaultBatchSize is the default [Config.BatchSize].
	DefaultBatchSize = 8
	// DefaultInFlight is the default [Config.InFlight].
	DefaultInFlight = 4
	// defaultMIMEType is recorded on new files without [Options.MIMEType].
	defaultMIMEType = "application/octet-stream"
	// unknownTool is recorded when [Config.Tool] is empty.
	unknownTool = "unknown"
	// clientUIDPrefix starts every generated ClientUID.
	clientUIDPrefix = "neutron-"
	// cleanupTimeout bounds rollback and leftover-draft deletes, which run
	// on a context that survives the caller's cancellation.
	cleanupTimeout = 30 * time.Second
	// logKeyLinkID is the slog attribute key for Drive link identifiers.
	logKeyLinkID = "link_id"
	// logKeyRevisionID is the slog attribute key for revision identifiers.
	logKeyRevisionID = "revision_id"
	// logKeyError is the slog attribute key for a tolerated error.
	logKeyError = "error"
)

// New constructs a [Client] from cfg. cfg.API and cfg.Nodes are required.
func New(cfg *Config) (*Client, error) {

	if cfg == nil || cfg.API == nil {
		return nil, ErrMissingAPI
	}

	if cfg.Nodes == nil {
		return nil, ErrMissingNodes
	}

	c := &Client{
		api:          cfg.API,
		nodes:        cfg.Nodes,
		crypto:       cfg.Crypto,
		clientUID:    cfg.ClientUID,
		tool:         cfg.Tool,
		encryptAhead: positiveOr(cfg.EncryptAhead, DefaultEncryptAhead),
		batchSize:    positiveOr(cfg.BatchSize, DefaultBatchSize),
		inFlight:     positiveOr(cfg.InFlight, DefaultInFlight),
		logger:       cfg.Logger,
	}
	c.applyDefaults()

	return c, nil
}

// Upload uploads f as a new file named name in folder parentID. Files of
// [BlockSize] bytes or less go through [Client.Prepare] and [Prepared.Send];
// larger files stream. On a name conflict it returns the wrapped
// [*api.ConflictError] and never overwrites.
func (c *Client) Upload(
	ctx context.Context,
	parentID string,
	name string,
	f *os.File,
	o *Options,
) (Result, error) {

	snap, err := snapshotOf(f)
	if err != nil {
		return Result{}, err
	}

	if snap.size <= BlockSize {
		p, err := c.prepareSnapshot(ctx, parentID, name, f, o, snap)
		if err != nil {
			return Result{}, err
		}

		return p.Send(ctx)
	}

	return c.uploadStream(ctx, parentID, name, f, o, snap)
}

// ClientUID returns the ClientUID this client sends with its drafts.
func (c *Client) ClientUID() string { return c.clientUID }

// applyDefaults fills the crypto model, logger, ClientUID, tool name, and
// buffer pool left empty by [Config].
func (c *Client) applyDefaults() {

	if c.crypto == nil {
		c.crypto = cryptomodel.New(nil)
	}

	if c.logger == nil {
		c.logger = slog.New(slog.DiscardHandler)
	}

	if c.clientUID == "" {
		c.clientUID = clientUIDPrefix + rand.Text()
	}

	if c.tool == "" {
		c.tool = unknownTool
	}

	c.buffers.New = func() any {
		buf := make([]byte, BlockSize)
		return &buf
	}
}

// writer returns the identity recorded with each committed revision.
func (c *Client) writer() cryptomodel.WriterIdentity {

	return cryptomodel.WriterIdentity{
		Tool:   c.tool,
		Model:  c.crypto.ModelID(),
		Format: c.crypto.WriterFormatVersion(),
	}
}

// baseTarget returns a [target] holding the volume and signing address,
// without file keys.
func (c *Client) baseTarget(ctx context.Context) (*target, error) {

	volumeID, err := c.nodes.VolumeID(ctx)
	if err != nil {
		return nil, fmt.Errorf("resolve drive volume: %w", err)
	}

	addr, err := c.nodes.SigningAddress(ctx)
	if err != nil {
		return nil, fmt.Errorf("resolve signing address: %w", err)
	}

	return &target{volumeID: volumeID, address: addr, signingKey: addr.Keyring.Keys[0]}, nil
}

// encryptBlock encrypts, signs, trial-decrypts, and hashes one plaintext
// block.
func (c *Client) encryptBlock(t *target, index int, plaintext []byte) (pendingBlock, error) {

	enc, err := c.crypto.EncryptBlock(&cryptomodel.EncryptBlockInput{
		Plaintext:  plaintext,
		NodeKey:    t.fileKey,
		ContentKey: t.contentKey,
		SigningKey: t.signingKey,
	})
	if err != nil {
		return pendingBlock{}, fmt.Errorf("encrypt block %d: %w", index, err)
	}

	return pendingBlock{index: index, size: int64(len(plaintext)), block: enc}, nil
}

// result builds the [Result] for a committed draft.
func (c *Client) result(node *nodes.Node, d *draft, m *manifest, size int64, sha1 string) Result {

	return Result{
		Node:          *node,
		RevisionID:    d.revisionID,
		Size:          size,
		EncryptedSize: m.encryptedSize,
		Blocks:        len(m.sizes),
		SHA1:          sha1,
		Writer:        c.writer(),
	}
}

// positiveOr returns v when it is positive, otherwise fallback.
func positiveOr(v, fallback int) int {

	if v > 0 {
		return v
	}

	return fallback
}

// blockCount returns the number of blocks for a plaintext of size bytes.
func blockCount(size int64) int {
	return int((size + BlockSize - 1) / BlockSize)
}

// intendedUploadSize coarsens size up to a whole number of blocks, so the
// draft announces roughly how much will be uploaded without the exact size.
func intendedUploadSize(size int64) *int64 {

	coarse := int64(blockCount(size)) * BlockSize

	return &coarse
}
