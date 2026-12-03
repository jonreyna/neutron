package nodes

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/pgp"
)

// Move moves and/or renames nodeID to newName under newParentID.
//
// When newParentID equals the node's current parent, Move uses the v2 rename
// endpoint, re-encrypting the name to the parent's key and recomputing its
// name hash. When newParentID differs, Move uses the v2 move endpoint and
// also re-encrypts and re-signs the node passphrase to the new parent's key.
// Both paths send the node's original hash for conflict detection and return
// a wrapped [*api.ConflictError] on Proton Code 2500.
func (s *Store) Move(ctx context.Context, nodeID, newParentID, newName string) (Node, error) {

	if err := cryptomodel.ValidateName(newName); err != nil {
		return Node{}, fmt.Errorf("validate move name: %w", err)
	}

	boot, dstParent, err := s.prepareFolderListing(ctx, newParentID)
	if err != nil {
		return Node{}, err
	}

	if len(dstParent.Keys.HashKey) == 0 {
		return Node{}, fmt.Errorf("destination parent %s: %w", newParentID, ErrMissingHashKey)
	}

	entry, err := s.GetEntry(ctx, nodeID)
	if err != nil {
		return Node{}, fmt.Errorf("load node %s for move: %w", nodeID, err)
	}

	signingKey, err := signingPrimaryKey(boot)
	if err != nil {
		return Node{}, err
	}

	newHash, err := s.crypto.HashName(newName, dstParent.Keys.HashKey)
	if err != nil {
		return Node{}, fmt.Errorf("hash moved name %q: %w", newName, err)
	}

	var updatedEntry *Entry
	if entry.Node.ParentID == newParentID {
		updatedEntry, err = s.renameInPlace(ctx, boot, entry, dstParent, newName, newHash, signingKey)
	} else {
		updatedEntry, err = s.moveAcrossFolders(ctx, boot, entry, dstParent, newName, newHash, signingKey)
	}

	if err != nil {
		return Node{}, err
	}

	s.cache.delete(nodeID)
	s.cache.put(updatedEntry)
	s.logger.DebugContext(
		ctx,
		"moved drive node",
		slog.String(logKeyLinkID, nodeID),
		slog.String(logKeyParentID, newParentID),
	)

	return updatedEntry.Node, nil
}

// renameInPlace renames entry under its existing parent via RenameLink.
func (s *Store) renameInPlace(
	ctx context.Context,
	boot *bootstrapState,
	entry *Entry,
	parent *Entry,
	newName string,
	newHash string,
	signingKey *pgp.Key,
) (*Entry, error) {

	encName, err := s.crypto.EncryptName(&cryptomodel.EncryptNameInput{
		Name:       newName,
		ParentKey:  parent.Keys.Key,
		SessionKey: entry.Keys.NameSessionKey,
		SigningKey: signingKey,
	})
	if err != nil {
		return nil, fmt.Errorf("encrypt renamed name %q: %w", newName, err)
	}

	req := api.RenameLinkRequest{
		Name:               encName,
		Hash:               newHash,
		NameSignatureEmail: boot.signingAddress.Email,
		OriginalHash:       entry.Node.NameHash,
	}
	if err := s.api.RenameLink(ctx, boot.volumeID, entry.Node.ID, req); err != nil {
		return nil, fmt.Errorf("rename node %s to %q: %w", entry.Node.ID, newName, err)
	}

	return cloneMovedEntry(entry, parent.Node.ID, newName, newHash, boot.signingAddress.Email, nil), nil
}

// moveAcrossFolders re-encrypts name and node passphrase to dstParent and
// calls MoveLink.
//
// Like the SDK's nodesManagement.ts moveNode, it sends the node passphrase
// signature and SignatureEmail only when the node has no key author (an
// anonymous upload). Proton rejects a move that re-signs a node that already
// has one with 422 Code=2000 ("You might be using an outdated app"), and the
// existing signature still verifies, since the passphrase itself is
// unchanged.
func (s *Store) moveAcrossFolders(
	ctx context.Context,
	boot *bootstrapState,
	entry *Entry,
	dstParent *Entry,
	newName string,
	newHash string,
	signingKey *pgp.Key,
) (*Entry, error) {

	encName, err := s.crypto.EncryptName(&cryptomodel.EncryptNameInput{
		Name:       newName,
		ParentKey:  dstParent.Keys.Key,
		SigningKey: signingKey,
	})
	if err != nil {
		return nil, fmt.Errorf("encrypt moved name %q: %w", newName, err)
	}

	encPass, err := s.crypto.EncryptNodePassphrase(&cryptomodel.EncryptPassphraseInput{
		Passphrase: entry.Keys.Passphrase,
		SessionKey: entry.Keys.PassphraseSessionKey,
		ParentKey:  dstParent.Keys.Key,
		SigningKey: signingKey,
	})
	if err != nil {
		return nil, fmt.Errorf("re-encrypt node passphrase for %s: %w", entry.Node.ID, err)
	}

	req := &api.MoveLinkRequest{
		ParentLinkID:       dstParent.Node.ID,
		Name:               encName,
		Hash:               newHash,
		OriginalHash:       entry.Node.NameHash,
		NodePassphrase:     encPass.ArmoredPassphrase,
		NameSignatureEmail: boot.signingAddress.Email,
	}

	keyAuthor := entry.Node.SignatureEmail
	if keyAuthor == "" {
		req.NodePassphraseSignature = encPass.ArmoredPassphraseSignature
		req.SignatureEmail = boot.signingAddress.Email
		keyAuthor = boot.signingAddress.Email
	}

	if err := s.api.MoveLink(ctx, boot.volumeID, entry.Node.ID, req); err != nil {
		return nil, fmt.Errorf("move node %s to %s/%q: %w", entry.Node.ID, dstParent.Node.ID, newName, err)
	}

	moved := cloneMovedEntry(entry, dstParent.Node.ID, newName, newHash, boot.signingAddress.Email, encPass.SessionKey)
	moved.Node.SignatureEmail = keyAuthor

	return moved, nil
}

// cloneMovedEntry builds an updated cached [Entry] after a move or rename.
func cloneMovedEntry(
	prev *Entry,
	newParentID string,
	newName string,
	newHash string,
	sigEmail string,
	newPassSK *pgp.SessionKey,
) *Entry {

	node := prev.Node
	node.ParentID = newParentID
	node.Name = newName
	node.NameHash = newHash
	node.NameSignatureEmail = sigEmail
	node.ModifyTime = time.Now().UTC()

	keys := *prev.Keys
	if newPassSK != nil {
		keys.PassphraseSessionKey = newPassSK
	}

	return &Entry{Node: node, Keys: &keys}
}
