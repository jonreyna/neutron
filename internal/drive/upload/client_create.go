package upload

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/drive/nodes"
)

// newFileFor validates name, loads the parent folder's keys, generates
// the file's node key, content key, encrypted name, and name hash, and
// chooses its media type from name and the content r.
func (c *Client) newFileFor(
	ctx context.Context,
	parentID string,
	name string,
	r io.ReaderAt,
	o *Options,
	size int64,
) (*newFile, error) {

	if err := cryptomodel.ValidateName(name); err != nil {
		return nil, fmt.Errorf("validate file name: %w", err)
	}

	parent, err := c.nodes.GetEntry(ctx, parentID)
	if err != nil {
		return nil, fmt.Errorf("load parent %s: %w", parentID, err)
	}

	if !parent.Node.IsFolder() {
		return nil, fmt.Errorf("parent %s: %w", parentID, nodes.ErrNotFolder)
	}

	if len(parent.Keys.HashKey) == 0 {
		return nil, fmt.Errorf("parent %s: %w", parentID, nodes.ErrMissingHashKey)
	}

	t, err := c.baseTarget(ctx)
	if err != nil {
		return nil, err
	}

	nf := &newFile{parentID: parentID, name: name, target: t}
	if err := c.generateFileKeys(nf, parent); err != nil {
		return nil, err
	}

	nf.req.MIMEType = o.mimeType(name, r)
	nf.req.IntendedUploadSize = intendedFileSize(size)

	return nf, nil
}

// generateFileKeys fills nf's file keys and create request under parent.
func (c *Client) generateFileKeys(nf *newFile, parent *nodes.Entry) error {

	t := nf.target
	fileNode, err := c.crypto.GenerateNodeKey(&cryptomodel.NodeKeyParams{
		ParentKey:  parent.Keys.Key,
		SigningKey: t.signingKey,
		File:       true,
	})
	if err != nil {
		return fmt.Errorf("generate file key: %w", err)
	}

	contentKey, err := c.crypto.GenerateContentKey(fileNode.Key)
	if err != nil {
		return fmt.Errorf("generate content key: %w", err)
	}

	encName, err := c.crypto.EncryptName(&cryptomodel.EncryptNameInput{
		Name:       nf.name,
		ParentKey:  parent.Keys.Key,
		SigningKey: t.signingKey,
	})
	if err != nil {
		return fmt.Errorf("encrypt file name: %w", err)
	}

	nameHash, err := c.crypto.HashName(nf.name, parent.Keys.HashKey)
	if err != nil {
		return fmt.Errorf("hash file name: %w", err)
	}

	t.fileKey = fileNode.Key
	t.contentKey = contentKey.SessionKey
	nf.keys = &nodes.NodeKeys{
		Key:                  fileNode.Key,
		Passphrase:           fileNode.Passphrase,
		PassphraseSessionKey: fileNode.PassphraseSessionKey,
	}
	nf.req = &api.CreateFileRequest{
		ParentLinkID:              nf.parentID,
		Name:                      encName,
		Hash:                      nameHash,
		ClientUID:                 c.clientUID,
		NodeKey:                   fileNode.ArmoredKey,
		NodePassphrase:            fileNode.ArmoredPassphrase,
		NodePassphraseSignature:   fileNode.ArmoredPassphraseSignature,
		ContentKeyPacket:          contentKey.Base64Packet,
		ContentKeyPacketSignature: contentKey.ArmoredSignature,
		SignatureAddress:          t.address.Email,
	}

	return nil
}

// createDraftFile creates nf's draft link and first revision and fetches its
// verification challenge. A leftover draft of this client's under the same
// name is deleted and the create retried once.
func (c *Client) createDraftFile(ctx context.Context, nf *newFile) (*draft, error) {

	t := nf.target
	resp, err := c.api.CreateFile(ctx, t.volumeID, nf.req)
	if err != nil {
		conflict, own := c.ownLeftoverDraft(err)
		if !own {
			return nil, fmt.Errorf("create file %q: %w", nf.name, err)
		}

		if delErr := c.deleteLink(ctx, t.volumeID, conflict.ExistingID); delErr != nil {
			return nil, fmt.Errorf("delete leftover draft %s: %w", conflict.ExistingID, delErr)
		}

		c.logger.DebugContext(ctx, "deleted leftover draft", slog.String(logKeyLinkID, conflict.ExistingID))

		resp, err = c.api.CreateFile(ctx, t.volumeID, nf.req)
		if err != nil {
			return nil, fmt.Errorf("create file %q after deleting leftover draft: %w", nf.name, err)
		}
	}

	d := &draft{linkID: resp.File.ID, revisionID: resp.File.RevisionID, newFile: true}
	c.logger.DebugContext(
		ctx,
		"created draft file",
		slog.String(logKeyLinkID, d.linkID),
		slog.String(logKeyRevisionID, d.revisionID),
	)

	if err := c.fetchVerification(ctx, t, d); err != nil {
		return nil, c.fail(ctx, t, d, err)
	}

	return d, nil
}

// ownLeftoverDraft reports whether err is a name conflict with a draft link
// that has no active revision and was created by this client.
func (c *Client) ownLeftoverDraft(err error) (*api.ConflictError, bool) {

	var conflict *api.ConflictError
	if !errors.As(err, &conflict) {
		return nil, false
	}

	own := conflict.ExistingID != "" &&
		conflict.ActiveRevisionID == "" &&
		conflict.DraftRevisionID != "" &&
		conflict.DraftClientUID == c.clientUID

	return conflict, own
}
