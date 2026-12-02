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

// CreateFolder creates a new Drive folder named name under parentID with an
// optional client modification timestamp mtime.
//
// On Proton Code 2500 (name conflict), CreateFolder never overwrites and
// returns the wrapped [*api.ConflictError] with existing link details. On
// success, the newly created folder and its unlocked keys are inserted
// directly into the bounded LRU cache so subsequent operations never need to
// fetch it from the server.
func (s *Store) CreateFolder(
	ctx context.Context,
	parentID string,
	name string,
	mtime time.Time,
) (Node, error) {

	if err := cryptomodel.ValidateName(name); err != nil {
		return Node{}, fmt.Errorf("validate folder name: %w", err)
	}

	boot, parentEntry, err := s.prepareFolderListing(ctx, parentID)
	if err != nil {
		return Node{}, err
	}

	if len(parentEntry.Keys.HashKey) == 0 {
		return Node{}, fmt.Errorf("parent %s: %w", parentID, ErrMissingHashKey)
	}

	signingKey, err := signingPrimaryKey(boot)
	if err != nil {
		return Node{}, err
	}

	req, keys, err := s.buildCreateFolderRequest(boot, parentEntry, name, mtime, signingKey)
	if err != nil {
		return Node{}, err
	}

	resp, err := s.api.CreateFolder(ctx, boot.volumeID, req)
	if err != nil {
		return Node{}, fmt.Errorf("create folder %q: %w", name, err)
	}

	entry := newCreatedFolderEntry(resp.Folder.ID, parentID, name, req, keys)
	s.cache.put(entry)
	s.logger.DebugContext(
		ctx,
		"created drive folder",
		slog.String(logKeyLinkID, entry.Node.ID),
		slog.String(logKeyParentID, parentID),
	)

	return entry.Node, nil
}

// newCreatedFolderEntry builds the directly cacheable [Entry] for a newly
// created folder so no follow-up LoadLinks fetch is needed.
func newCreatedFolderEntry(
	linkID string,
	parentID string,
	name string,
	req *api.CreateFolderRequest,
	keys *NodeKeys,
) *Entry {

	now := time.Now().UTC()

	return &Entry{
		Node: Node{
			ID:                 linkID,
			ParentID:           parentID,
			Type:               api.LinkTypeFolder,
			State:              api.LinkStateActive,
			Name:               name,
			NameHash:           req.Hash,
			CreateTime:         now,
			ModifyTime:         now,
			XAttr:              req.XAttr,
			SignatureEmail:     req.SignatureEmail,
			NameSignatureEmail: req.SignatureEmail,
		},
		Keys: keys,
	}
}

// buildCreateFolderRequest generates folder keys, encrypted name, lookup
// hash, and optional folder XAttr for POST /drive/v2/volumes/{vol}/folders.
func (s *Store) buildCreateFolderRequest(
	boot *bootstrapState,
	parentEntry *Entry,
	name string,
	mtime time.Time,
	signingKey *pgp.Key,
) (*api.CreateFolderRequest, *NodeKeys, error) {

	folderNode, err := s.crypto.GenerateNodeKey(&cryptomodel.NodeKeyParams{
		ParentKey:  parentEntry.Keys.Key,
		SigningKey: signingKey,
		File:       false,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("generate folder key: %w", err)
	}

	hashKey, err := s.crypto.GenerateHashKey(folderNode.Key)
	if err != nil {
		return nil, nil, fmt.Errorf("generate folder hash key: %w", err)
	}

	encName, err := s.crypto.EncryptName(&cryptomodel.EncryptNameInput{
		Name:       name,
		ParentKey:  parentEntry.Keys.Key,
		SigningKey: signingKey,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("encrypt folder name: %w", err)
	}

	nameHash, err := s.crypto.HashName(name, parentEntry.Keys.HashKey)
	if err != nil {
		return nil, nil, fmt.Errorf("hash folder name: %w", err)
	}

	encXAttr, err := s.encryptFolderXAttr(mtime, folderNode.Key, signingKey)
	if err != nil {
		return nil, nil, err
	}

	req := &api.CreateFolderRequest{
		ParentLinkID:            parentEntry.Node.ID,
		NodeKey:                 folderNode.ArmoredKey,
		NodeHashKey:             hashKey.ArmoredHashKey,
		NodePassphrase:          folderNode.ArmoredPassphrase,
		NodePassphraseSignature: folderNode.ArmoredPassphraseSignature,
		SignatureEmail:          boot.signingAddress.Email,
		Name:                    encName,
		Hash:                    nameHash,
		XAttr:                   encXAttr,
	}
	keys := &NodeKeys{
		Key:                  folderNode.Key,
		Passphrase:           folderNode.Passphrase,
		PassphraseSessionKey: folderNode.PassphraseSessionKey,
		HashKey:              hashKey.HashKey,
	}

	return req, keys, nil
}

// encryptFolderXAttr encodes a folder modification timestamp into encrypted
// XAttr when mtime is non-zero.
func (s *Store) encryptFolderXAttr(
	mtime time.Time,
	folderKey *pgp.Key,
	signingKey *pgp.Key,
) (string, error) {

	if mtime.IsZero() {
		return "", nil
	}

	armored, err := s.crypto.EncryptXAttr(&cryptomodel.EncryptXAttrInput{
		XAttr: &cryptomodel.XAttr{
			ModificationTime:    mtime.UTC(),
			HasModificationTime: true,
		},
		NodeKey:    folderKey,
		SigningKey: signingKey,
	})
	if err != nil {
		return "", fmt.Errorf("encrypt folder xattr: %w", err)
	}

	return armored, nil
}

// signingPrimaryKey returns the primary unlocked signing key from boot.
func signingPrimaryKey(boot *bootstrapState) (*pgp.Key, error) {

	if boot.signingAddress.Keyring == nil || len(boot.signingAddress.Keyring.Keys) == 0 {
		return nil, fmt.Errorf("select signing key: %w", ErrMissingKeyrings)
	}

	return boot.signingAddress.Keyring.Keys[0], nil
}
