package upload

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/drive/nodes"
)

// UploadRevision uploads f as a new revision of the existing file fileID and
// makes it the active revision. The revision reuses the file's content
// session key, so its blocks keep the file's existing format (AEAD or
// legacy). A draft revision this client left behind is deleted and the
// create retried once; any other draft returns the wrapped
// [*api.ConflictError].
func (c *Client) UploadRevision(ctx context.Context, fileID string, f *os.File, o *Options) (Result, error) {

	snap, err := snapshotOf(f)
	if err != nil {
		return Result{}, err
	}

	entry, t, err := c.revisionTarget(ctx, fileID)
	if err != nil {
		return Result{}, err
	}

	d, err := c.createDraftRevision(ctx, t, entry, snap.size)
	if err != nil {
		return Result{}, err
	}

	out, err := c.streamAndCommit(ctx, t, d, f, o, snap)
	if err != nil {
		return Result{}, err
	}

	updated := revisedEntry(entry, d, out)
	c.nodes.Put(updated)

	return c.result(&updated.Node, d, out.manifest, snap.size, out.sha1), nil
}

// revisionTarget loads file fileID and returns it with a [target] holding
// its node key and existing content session key.
func (c *Client) revisionTarget(ctx context.Context, fileID string) (*nodes.Entry, *target, error) {

	entry, err := c.nodes.GetEntry(ctx, fileID)
	if err != nil {
		return nil, nil, fmt.Errorf("load file %s: %w", fileID, err)
	}

	if !entry.Node.IsFile() {
		return nil, nil, fmt.Errorf("node %s: %w", fileID, ErrNotFile)
	}

	t, err := c.baseTarget(ctx)
	if err != nil {
		return nil, nil, err
	}

	key, err := c.crypto.DecryptContentKey(&cryptomodel.DecryptContentKeyInput{
		Base64Packet:     entry.Node.ContentKeyPacket,
		ArmoredSignature: entry.Node.ContentKeyPacketSignature,
		NodeKey:          entry.Keys.Key,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("decrypt content key of file %s: %w", fileID, err)
	}

	if key.VerifyErr != nil {
		c.logger.DebugContext(
			ctx,
			"accepted content key with unverified signature",
			slog.String(logKeyLinkID, fileID),
			slog.String(logKeyError, key.VerifyErr.Error()),
		)
	}

	t.fileKey = entry.Keys.Key
	t.contentKey = key.SessionKey

	return entry, t, nil
}

// createDraftRevision creates a draft revision on entry's file and fetches
// its verification challenge. A draft revision of this client's is deleted
// and the create retried once.
func (c *Client) createDraftRevision(
	ctx context.Context,
	t *target,
	entry *nodes.Entry,
	size int64,
) (*draft, error) {

	fileID := entry.Node.ID
	req := api.CreateRevisionRequest{
		CurrentRevisionID:  entry.Node.ActiveRevisionID,
		ClientUID:          c.clientUID,
		IntendedUploadSize: intendedRevisionSize(size),
	}

	resp, err := c.api.CreateRevision(ctx, t.volumeID, fileID, req)
	if err != nil {
		conflict, own := c.ownDraftRevision(err)
		if !own {
			return nil, fmt.Errorf("create revision of file %s: %w", fileID, err)
		}

		delErr := c.api.DeleteRevision(ctx, t.volumeID, fileID, conflict.DraftRevisionID)
		if delErr != nil {
			return nil, fmt.Errorf("delete leftover draft revision %s: %w", conflict.DraftRevisionID, delErr)
		}

		c.logger.DebugContext(
			ctx,
			"deleted leftover draft revision",
			slog.String(logKeyLinkID, fileID),
			slog.String(logKeyRevisionID, conflict.DraftRevisionID),
		)

		resp, err = c.api.CreateRevision(ctx, t.volumeID, fileID, req)
		if err != nil {
			return nil, fmt.Errorf("create revision of file %s after deleting leftover draft: %w", fileID, err)
		}
	}

	d := &draft{linkID: fileID, revisionID: resp.Revision.ID}
	if err := c.fetchVerification(ctx, t, d); err != nil {
		return nil, c.fail(ctx, t, d, err)
	}

	return d, nil
}

// ownDraftRevision reports whether err is a conflict with a draft revision
// this client created.
func (c *Client) ownDraftRevision(err error) (*api.ConflictError, bool) {

	var conflict *api.ConflictError
	if !errors.As(err, &conflict) {
		return nil, false
	}

	return conflict, conflict.DraftRevisionID != "" && conflict.DraftClientUID == c.clientUID
}

// revisedEntry returns a copy of entry whose node reflects the committed
// revision in d and out.
func revisedEntry(entry *nodes.Entry, d *draft, out *streamOutcome) *nodes.Entry {

	updated := *entry
	updated.Node.ActiveRevisionID = d.revisionID
	updated.Node.ActiveRevisionEncryptedSize = out.manifest.encryptedSize
	updated.Node.XAttr = out.commit.XAttr
	updated.Node.ModifyTime = time.Now().UTC()

	return &updated
}
