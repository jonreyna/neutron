package drivetest

import "github.com/jonreyna/neutron/internal/drive/api"

// nodeRecord stores the in-memory state of one Drive folder or file link.
type nodeRecord struct {
	// link holds the wire metadata for this node.
	link api.LinkInfo
	// folder holds folder fields when link.Type is LinkTypeFolder.
	folder *api.FolderInfo
	// contentKeyPacket is the base64 PKESK packet for files.
	contentKeyPacket string
	// contentKeyPacketSig is the armored signature over the session key.
	contentKeyPacketSig string
	// mediaType is the file MIME type.
	mediaType string
	// activeRevID is the ID of the current active revision, if any.
	activeRevID string
	// draftRevID is the ID of the current uncommitted draft revision.
	draftRevID string
	// draftClientUID is the ClientUID of the uncommitted draft revision.
	draftClientUID string
	// seipdVersion records the OpenPGP SEIPD version (1 or 2) established
	// by the file's first uploaded block/revision so later revisions must
	// match.
	seipdVersion uint8
	// revisions holds all revisions belonging to this file by revision ID.
	revisions map[string]*revisionRecord
}
