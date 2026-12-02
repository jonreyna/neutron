package upload

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/syncx"
)

// errMissingUploadLink reports a /drive/blocks response without a storage
// URL for a requested block.
var errMissingUploadLink = errors.New("missing upload link")

// fetchVerification stores the draft revision's 32-byte verifier challenge
// in d.
func (c *Client) fetchVerification(ctx context.Context, t *target, d *draft) error {

	resp, err := c.api.VerificationData(ctx, t.volumeID, d.linkID, d.revisionID)
	if err != nil {
		return fmt.Errorf("fetch verification data for revision %s: %w", d.revisionID, err)
	}

	code, err := base64.StdEncoding.DecodeString(resp.VerificationCode)
	if err != nil {
		return fmt.Errorf("decode verification code for revision %s: %w", d.revisionID, err)
	}

	if len(code) != cryptomodel.VerifierCodeSize {
		return fmt.Errorf(
			"%w: revision %s has %d bytes, want %d",
			cryptomodel.ErrInvalidVerifierCode,
			d.revisionID,
			len(code),
			cryptomodel.VerifierCodeSize,
		)
	}

	d.verificationCode = code

	return nil
}

// sendBlocks requests storage URLs for blocks in batches and uploads them,
// returning the manifest of everything received in index order. It returns
// when blocks is closed or the first error occurs.
func (c *Client) sendBlocks(
	ctx context.Context,
	t *target,
	d *draft,
	blocks <-chan pendingBlock,
	expected int,
) (*manifest, error) {

	m := newManifest(expected)
	batch := make([]pendingBlock, 0, c.batchSize)

	for b := range blocks {
		m.add(&b)

		batch = append(batch, b)
		if len(batch) < c.batchSize {
			continue
		}

		if err := c.sendBatch(ctx, t, d, batch); err != nil {
			return nil, err
		}

		clear(batch)
		batch = batch[:0]
	}

	if len(batch) > 0 {
		if err := c.sendBatch(ctx, t, d, batch); err != nil {
			return nil, err
		}
	}

	return m, nil
}

// sendBatch requests storage URLs for batch and POSTs its blocks, at most
// c.inFlight at a time.
func (c *Client) sendBatch(ctx context.Context, t *target, d *draft, batch []pendingBlock) error {

	links, err := c.requestUploadLinks(ctx, t, d, batch)
	if err != nil {
		return err
	}

	g, gctx := syncx.NewGroup(ctx)
	g.SetLimit(c.inFlight)

	for _, b := range batch {
		link := links[b.index]
		g.Go(func() error {

			if err := c.api.UploadBlock(gctx, link.BareURL, link.Token, b.block.Ciphertext); err != nil {
				return fmt.Errorf("upload block %d: %w", b.index, err)
			}

			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return fmt.Errorf("upload blocks %d-%d: %w", batch[0].index, batch[len(batch)-1].index, err)
	}

	return nil
}

// requestUploadLinks asks /drive/blocks for one storage URL per block in
// batch and returns them keyed by block index.
func (c *Client) requestUploadLinks(
	ctx context.Context,
	t *target,
	d *draft,
	batch []pendingBlock,
) (map[int]api.BlockUploadLink, error) {

	list := make([]api.UploadBlockInput, 0, len(batch))
	for _, b := range batch {
		token, err := c.crypto.VerifierToken(d.verificationCode, b.block.Ciphertext)
		if err != nil {
			return nil, fmt.Errorf("compute verifier token for block %d: %w", b.index, err)
		}

		list = append(list, api.UploadBlockInput{
			Index:        b.index,
			Size:         int64(len(b.block.Ciphertext)),
			Hash:         b.block.Hash,
			EncSignature: b.block.EncSignature,
			Verifier:     &api.VerifierToken{Token: token},
		})
	}

	resp, err := c.api.RequestBlockUpload(ctx, &api.RequestUploadRequest{
		AddressID:  t.address.ID,
		VolumeID:   t.volumeID,
		LinkID:     d.linkID,
		RevisionID: d.revisionID,
		BlockList:  list,
	})
	if err != nil {
		first, last := batch[0].index, batch[len(batch)-1].index

		return nil, fmt.Errorf("request upload links for blocks %d-%d: %w", first, last, err)
	}

	links := make(map[int]api.BlockUploadLink, len(resp.UploadLinks))
	for _, link := range resp.UploadLinks {
		links[link.Index] = link
	}

	for _, b := range batch {
		if _, ok := links[b.index]; !ok {
			return nil, fmt.Errorf("block %d: %w", b.index, errMissingUploadLink)
		}
	}

	return links, nil
}

// commitRequest encrypts the revision's XAttr and signs its block manifest.
func (c *Client) commitRequest(
	t *target,
	m *manifest,
	size int64,
	sha1 string,
	mtime time.Time,
) (*api.CommitRevisionRequest, error) {

	xattr, err := c.crypto.EncryptXAttr(&cryptomodel.EncryptXAttrInput{
		XAttr: &cryptomodel.XAttr{
			ModificationTime:    mtime,
			HasModificationTime: true,
			Size:                size,
			HasSize:             true,
			BlockSizes:          m.sizes,
			SHA1:                sha1,
		},
		NodeKey:    t.fileKey,
		SigningKey: t.signingKey,
	})
	if err != nil {
		return nil, fmt.Errorf("encrypt revision xattr: %w", err)
	}

	signature, err := c.crypto.SignManifest(m.digests, t.signingKey)
	if err != nil {
		return nil, fmt.Errorf("sign revision manifest: %w", err)
	}

	return &api.CommitRevisionRequest{
		ManifestSignature: signature,
		SignatureAddress:  t.address.Email,
		XAttr:             xattr,
	}, nil
}

// commit seals draft d with req, rolling it back on failure.
func (c *Client) commit(ctx context.Context, t *target, d *draft, req *api.CommitRevisionRequest) error {

	if err := c.api.CommitRevision(ctx, t.volumeID, d.linkID, d.revisionID, *req); err != nil {
		return c.fail(ctx, t, d, fmt.Errorf("commit revision %s: %w", d.revisionID, err))
	}

	c.logger.DebugContext(
		ctx,
		"committed revision",
		slog.String(logKeyLinkID, d.linkID),
		slog.String(logKeyRevisionID, d.revisionID),
	)

	return nil
}

// fail rolls back draft d and returns cause, joined with the rollback error
// when the rollback also failed.
func (c *Client) fail(ctx context.Context, t *target, d *draft, cause error) error {

	if err := c.rollback(ctx, t, d); err != nil {
		return errors.Join(cause, err)
	}

	return cause
}

// rollback deletes draft d (the new link, or just the new revision) on a
// short context that survives ctx's cancellation.
func (c *Client) rollback(ctx context.Context, t *target, d *draft) error {

	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()

	var err error
	if d.newFile {
		err = c.deleteLink(cleanupCtx, t.volumeID, d.linkID)
	} else {
		err = c.api.DeleteRevision(cleanupCtx, t.volumeID, d.linkID, d.revisionID)
	}

	if err != nil {
		return fmt.Errorf("roll back draft revision %s: %w", d.revisionID, err)
	}

	c.logger.DebugContext(
		cleanupCtx,
		"rolled back draft",
		slog.String(logKeyLinkID, d.linkID),
		slog.String(logKeyRevisionID, d.revisionID),
	)

	return nil
}

// deleteLink permanently deletes linkID with delete_multiple and checks its
// per-link response.
func (c *Client) deleteLink(ctx context.Context, volumeID, linkID string) error {

	resp, err := c.api.DeleteLinks(ctx, volumeID, []string{linkID})
	if err != nil {
		return fmt.Errorf("delete link %s: %w", linkID, err)
	}

	for _, item := range resp.Responses {
		if item.LinkID == linkID && item.Response.Code != api.CodeOK {
			status := item.Response

			return fmt.Errorf("%w: link %s: code %d: %s", ErrDeleteFailed, linkID, status.Code, status.Error)
		}
	}

	return nil
}
