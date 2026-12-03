package download

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/drive/nodes"
	"github.com/jonreyna/neutron/internal/pgp"
)

// Client reads decrypted file attributes and opens verified block streams
// from Proton Drive v2 revisions. It is safe for concurrent use.
type Client struct {
	// api sends Proton Drive v2 revision and storage download requests.
	api *api.Client
	// nodes supplies decrypted nodes, unlocked node keys, and volume IDs.
	nodes *nodes.Store
	// crypto decrypts XAttr, content keys, and blocks.
	crypto cryptomodel.Interface
	// pageSize is the number of blocks requested per GetRevision page.
	pageSize int
	// requireCompressedXAttr rejects uncompressed XAttr unless a reader
	// quirk overrides it.
	requireCompressedXAttr bool
	// logger records past-tense diagnostic events.
	logger *slog.Logger
}

const (
	// DefaultPageSize is the default number of block URLs fetched per
	// GetRevision call.
	DefaultPageSize = 50
	// unboundedLength signals Open to read through the end of the file.
	unboundedLength int64 = -1
	// logKeyLinkID is the slog attribute key for Drive link IDs.
	logKeyLinkID = "link_id"
	// logKeyRevisionID is the slog attribute key for revision IDs.
	logKeyRevisionID = "revision_id"
	// logKeyBlocksSelected is the slog attribute key for selected block count.
	logKeyBlocksSelected = "blocks_selected"
	// logKeyOffset is the slog attribute key for read offset.
	logKeyOffset = "offset"
	// logKeyLength is the slog attribute key for read length.
	logKeyLength = "length"
)

// New constructs a download [Client] from cfg. Both cfg.API and cfg.Nodes
// are required.
func New(cfg *Config) (*Client, error) {

	if cfg == nil || cfg.API == nil {
		return nil, ErrMissingAPI
	}

	if cfg.Nodes == nil {
		return nil, ErrMissingNodes
	}

	crypto := cfg.Crypto
	if crypto == nil {
		crypto = cryptomodel.New(nil)
	}

	pageSize := cfg.PageSize
	if pageSize <= 0 {
		pageSize = DefaultPageSize
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	return &Client{
		api:                    cfg.API,
		nodes:                  cfg.Nodes,
		crypto:                 crypto,
		pageSize:               pageSize,
		requireCompressedXAttr: cfg.RequireCompressedXAttr,
		logger:                 logger,
	}, nil
}

// Attributes returns the decrypted extended attributes of nodeID. When XAttr
// omits ModificationTime (such as rclone#10467-style uploads), ModTime falls
// back to the node's server ModifyTime (or CreateTime).
func (c *Client) Attributes(ctx context.Context, nodeID string) (Attributes, error) {
	return c.AttributesWithQuirk(ctx, nodeID, "")
}

// AttributesWithQuirk reads decrypted attributes for nodeID using an optional
// backwards-compatibility reader quirk from [cryptomodel].
func (c *Client) AttributesWithQuirk(ctx context.Context, nodeID, quirk string) (Attributes, error) {

	entry, err := c.nodes.GetEntry(ctx, nodeID)
	if err != nil {
		return Attributes{}, fmt.Errorf("load node %s: %w", nodeID, err)
	}

	xattrRaw := entry.Node.XAttr
	if xattrRaw == "" && entry.Node.IsFile() && entry.Node.ActiveRevisionID != "" {
		rev, revErr := c.fetchRevisionMetadata(ctx, entry.Node.ID, entry.Node.ActiveRevisionID)
		if revErr != nil {
			return Attributes{}, revErr
		}

		xattrRaw = rev.XAttr
	}

	return c.decodeAttributes(entry, xattrRaw, quirk)
}

// Open opens fileID for verified plaintext reading starting at offset for at
// most length bytes. Pass length < 0 to read through EOF. When XAttr carries
// BlockSizes, Open downloads only blocks overlapping [offset, offset+length).
func (c *Client) Open(ctx context.Context, fileID string, offset, length int64) (*Reader, error) {
	return c.OpenWithQuirk(ctx, fileID, offset, length, "")
}

// OpenWithQuirk opens fileID like [Client.Open] while enabling an optional
// backwards-compatibility reader quirk from [cryptomodel].
func (c *Client) OpenWithQuirk(
	ctx context.Context,
	fileID string,
	offset int64,
	length int64,
	quirk string,
) (*Reader, error) {

	entry, err := c.loadFileEntry(ctx, fileID, offset)
	if err != nil {
		return nil, err
	}

	rev, blocks, err := c.fetchAllRevisionBlocks(ctx, entry.Node.ID, entry.Node.ActiveRevisionID)
	if err != nil {
		return nil, err
	}

	attrs, err := c.decodeAttributes(entry, preferNonEmpty(rev.XAttr, entry.Node.XAttr), quirk)
	if err != nil {
		return nil, err
	}

	manifestErr := c.verifyRevisionManifest(&rev, blocks, entry.Node.SignatureEmail)
	plan := planReadRange(blocks, attrs.BlockSizes, offset, length)
	if len(plan.blocks) == 0 || plan.remaining == 0 {
		return &Reader{
			attrs:             attrs,
			manifestVerifyErr: manifestErr,
			remaining:         0,
		}, nil
	}

	contentKey, err := c.decryptContentKey(entry)
	if err != nil {
		return nil, err
	}

	c.logger.DebugContext(
		ctx,
		"opened drive file",
		slog.String(logKeyLinkID, fileID),
		slog.String(logKeyRevisionID, entry.Node.ActiveRevisionID),
		slog.Int(logKeyBlocksSelected, len(plan.blocks)),
		slog.Int64(logKeyOffset, offset),
		slog.Int64(logKeyLength, length),
	)

	return &Reader{
		downloadBlock: func(bareURL, token string) ([]byte, error) {
			return c.api.DownloadBlock(ctx, bareURL, token)
		},
		crypto:            c.crypto,
		contentKey:        contentKey,
		attrs:             attrs,
		manifestVerifyErr: manifestErr,
		blocks:            plan.blocks,
		skip:              plan.skip,
		remaining:         plan.remaining,
	}, nil
}

// loadFileEntry validates offset and loads an active file entry.
func (c *Client) loadFileEntry(ctx context.Context, fileID string, offset int64) (*nodes.Entry, error) {

	if offset < 0 {
		return nil, fmt.Errorf("%w: offset %d < 0", ErrInvalidRange, offset)
	}

	entry, err := c.nodes.GetEntry(ctx, fileID)
	if err != nil {
		return nil, fmt.Errorf("load file %s: %w", fileID, err)
	}

	if !entry.Node.IsFile() {
		return nil, fmt.Errorf("%w: %s", ErrNotAFile, fileID)
	}

	if entry.Node.ActiveRevisionID == "" {
		return nil, fmt.Errorf("%w: %s", ErrNoActiveRevision, fileID)
	}

	return entry, nil
}

// fetchRevisionMetadata loads revision metadata without requesting block URLs.
func (c *Client) fetchRevisionMetadata(
	ctx context.Context,
	linkID string,
	revID string,
) (api.RevisionDetails, error) {

	volID, err := c.nodes.VolumeID(ctx)
	if err != nil {
		return api.RevisionDetails{}, fmt.Errorf("resolve volume for revision metadata: %w", err)
	}

	resp, err := c.api.GetRevision(ctx, volID, linkID, revID, api.GetRevisionParams{
		NoBlockURLs: true,
	})
	if err != nil {
		return api.RevisionDetails{}, fmt.Errorf("fetch revision %s: %w", revID, err)
	}

	return resp.Revision, nil
}

// fetchAllRevisionBlocks pages through GetRevision to collect all block
// descriptors sorted by 1-based block index.
func (c *Client) fetchAllRevisionBlocks(
	ctx context.Context,
	linkID string,
	revID string,
) (api.RevisionDetails, []api.BlockInfo, error) {

	volID, err := c.nodes.VolumeID(ctx)
	if err != nil {
		return api.RevisionDetails{}, nil, fmt.Errorf("resolve volume for open: %w", err)
	}

	var firstRev api.RevisionDetails
	var all []api.BlockInfo
	fromIndex := 1

	for {
		resp, err := c.api.GetRevision(ctx, volID, linkID, revID, api.GetRevisionParams{
			PageSize:       c.pageSize,
			FromBlockIndex: fromIndex,
		})
		if err != nil {
			return api.RevisionDetails{}, nil, fmt.Errorf("fetch revision %s blocks: %w", revID, err)
		}

		if fromIndex == 1 {
			firstRev = resp.Revision
		}

		page := resp.Revision.Blocks
		all = append(all, page...)
		if len(page) < c.pageSize {
			break
		}

		nextFrom := page[len(page)-1].Index + 1
		if nextFrom <= fromIndex {
			break
		}

		fromIndex = nextFrom
	}

	slices.SortFunc(all, func(a, b api.BlockInfo) int {
		return cmp.Compare(a.Index, b.Index)
	})

	return firstRev, all, nil
}

// decodeAttributes decrypts xattrRaw (when non-empty) and applies the
// server-timestamp fallback when XAttr omits ModificationTime.
func (c *Client) decodeAttributes(entry *nodes.Entry, xattrRaw, quirk string) (Attributes, error) {

	attrs := Attributes{
		NodeID:        entry.Node.ID,
		RevisionID:    entry.Node.ActiveRevisionID,
		EncryptedSize: entry.Node.ActiveRevisionEncryptedSize,
		ModTime:       fallbackModTime(&entry.Node),
	}

	if xattrRaw == "" {
		return attrs, nil
	}

	requireComp := c.requireCompressedXAttr && quirk != cryptomodel.QuirkUncompressedXAttr
	dec, err := c.crypto.DecryptXAttr(&cryptomodel.DecryptXAttrInput{
		ArmoredXAttr:      xattrRaw,
		NodeKey:           entry.Keys.Key,
		VerifyKeys:        c.nodes.VerifyKeys(entry.Node.SignatureEmail),
		RequireCompressed: requireComp,
	})
	if err != nil {
		return Attributes{}, fmt.Errorf("decrypt xattr for %s: %w", entry.Node.ID, err)
	}

	attrs.HasXAttr = true
	attrs.XAttrVerifyErr = dec.VerifyErr
	attrs.Size = dec.XAttr.Size
	attrs.HasSize = dec.XAttr.HasSize
	attrs.SHA1 = dec.XAttr.SHA1
	attrs.BlockSizes = slices.Clone(dec.XAttr.BlockSizes)

	if dec.XAttr.HasModificationTime {
		attrs.ModTime = dec.XAttr.ModificationTime
		attrs.ModTimeFromXAttr = true
	}

	return attrs, nil
}

// decryptContentKey unlocks the file's content session key using the node's
// private key.
func (c *Client) decryptContentKey(entry *nodes.Entry) (*pgp.SessionKey, error) {

	dec, err := c.crypto.DecryptContentKey(&cryptomodel.DecryptContentKeyInput{
		Base64Packet:     entry.Node.ContentKeyPacket,
		ArmoredSignature: entry.Node.ContentKeyPacketSignature,
		NodeKey:          entry.Keys.Key,
		VerifyKeys:       c.nodes.VerifyKeys(entry.Node.SignatureEmail),
	})
	if err != nil {
		return nil, fmt.Errorf("decrypt content key for %s: %w", entry.Node.ID, err)
	}

	return dec.SessionKey, nil
}

// verifyRevisionManifest verifies rev.ManifestSignature against the ordered
// block digests from GetRevision.
func (c *Client) verifyRevisionManifest(
	rev *api.RevisionDetails,
	blocks []api.BlockInfo,
	fallbackEmail string,
) error {

	if rev.ManifestSignature == "" {
		return nil
	}

	digests := make([][]byte, 0, len(blocks))
	for _, blk := range blocks {
		raw, err := decodeBlockDigest(blk.Hash)
		if err != nil {
			return err
		}

		digests = append(digests, raw)
	}

	verifyKeys := c.nodes.VerifyKeys(preferNonEmpty(rev.SignatureEmail, fallbackEmail))
	if verifyKeys == nil {
		return nil
	}

	if err := c.crypto.VerifyManifest(digests, rev.ManifestSignature, verifyKeys); err != nil {
		return fmt.Errorf("verify revision manifest: %w", err)
	}

	return nil
}

// planReadRange selects the minimal block slice, initial plaintext byte skip,
// and byte limit for reading [offset, offset+length).
func planReadRange(
	blocks []api.BlockInfo,
	blockSizes []int64,
	offset int64,
	length int64,
) readPlan {

	if length == 0 || len(blocks) == 0 {
		return readPlan{}
	}

	if len(blockSizes) != len(blocks) {
		return fallbackReadPlan(blocks, offset, length)
	}

	spans, totalSize := buildBlockSpans(blocks, blockSizes)
	if offset >= totalSize {
		return readPlan{}
	}

	end := clampReadEnd(offset, length, totalSize)

	return selectOverlappingSpans(spans, offset, end)
}

// fallbackReadPlan returns a sequential read plan when BlockSizes is absent.
func fallbackReadPlan(blocks []api.BlockInfo, offset, length int64) readPlan {

	remaining := unboundedLength
	if length > 0 {
		remaining = length
	}

	return readPlan{
		blocks:    blocks,
		skip:      offset,
		remaining: remaining,
	}
}

// clampReadEnd computes the exclusive end byte offset within totalSize.
func clampReadEnd(offset, length, totalSize int64) int64 {

	if length > 0 && offset+length < totalSize {
		return offset + length
	}

	return totalSize
}

// selectOverlappingSpans picks blocks overlapping [offset, end).
func selectOverlappingSpans(spans []blockSpan, offset, end int64) readPlan {

	selected := make([]api.BlockInfo, 0, len(spans))
	var firstStart int64
	for _, sp := range spans {
		if sp.end <= offset || sp.start >= end {
			continue
		}

		if len(selected) == 0 {
			firstStart = sp.start
		}

		selected = append(selected, sp.info)
	}

	if len(selected) == 0 {
		return readPlan{}
	}

	return readPlan{
		blocks:    selected,
		skip:      offset - firstStart,
		remaining: end - offset,
	}
}

// buildBlockSpans maps each block to its [start, end) plaintext byte span.
func buildBlockSpans(blocks []api.BlockInfo, blockSizes []int64) ([]blockSpan, int64) {

	spans := make([]blockSpan, len(blocks))
	var pos int64
	for i, blk := range blocks {
		next := pos + blockSizes[i]
		spans[i] = blockSpan{
			info:  blk,
			start: pos,
			end:   next,
		}
		pos = next
	}

	return spans, pos
}

// fallbackModTime returns node's server ModifyTime, falling back to
// CreateTime if ModifyTime is zero.
func fallbackModTime(node *nodes.Node) time.Time {

	if !node.ModifyTime.IsZero() {
		return node.ModifyTime
	}

	return node.CreateTime
}

// preferNonEmpty returns primary when non-empty, otherwise fallback.
func preferNonEmpty(primary, fallback string) string {

	if primary != "" {
		return primary
	}

	return fallback
}
