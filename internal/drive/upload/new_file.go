package upload

import (
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/nodes"
)

// newFile holds everything a new-file draft is created from: its target
// keys, the create request, and the keys to cache after commit.
type newFile struct {
	// parentID is the folder the file is created in.
	parentID string
	// name is the plaintext file name.
	name string
	// target holds the volume, signing address, and new file keys.
	target *target
	// req is the POST /drive/v2/volumes/{vol}/files body.
	req *api.CreateFileRequest
	// keys are the new file's unlocked node keys.
	keys *nodes.NodeKeys
}

// entry builds the cache entry for nf after its draft d committed.
func (nf *newFile) entry(d *draft, m *manifest, commit *api.CommitRevisionRequest) *nodes.Entry {

	now := time.Now().UTC()

	return &nodes.Entry{
		Node: nodes.Node{
			ID:                          d.linkID,
			ParentID:                    nf.parentID,
			Type:                        api.LinkTypeFile,
			State:                       api.LinkStateActive,
			Name:                        nf.name,
			NameHash:                    nf.req.Hash,
			CreateTime:                  now,
			ModifyTime:                  now,
			MIMEType:                    nf.req.MIMEType,
			TotalEncryptedSize:          m.encryptedSize,
			ActiveRevisionID:            d.revisionID,
			ActiveRevisionEncryptedSize: m.encryptedSize,
			XAttr:                       commit.XAttr,
			ContentKeyPacket:            nf.req.ContentKeyPacket,
			ContentKeyPacketSignature:   nf.req.ContentKeyPacketSignature,
			SignatureEmail:              nf.req.SignatureAddress,
			NameSignatureEmail:          nf.req.SignatureAddress,
		},
		Keys: nf.keys,
	}
}
