package upload

import (
	"context"

	"github.com/jonreyna/neutron/internal/drive/api"
)

// Prepared is a small file that has been read, hashed, and encrypted but not
// yet sent. It holds only ciphertext, so its memory is close to the file's
// size. Build one with [Client.Prepare].
type Prepared struct {
	// client sends the upload.
	client *Client
	// file holds the new file's keys and create request.
	file *newFile
	// blocks holds the single encrypted block, or none for an empty file.
	blocks []pendingBlock
	// manifest holds the block digest and size.
	manifest *manifest
	// commit is the ready commit request (XAttr and manifest signature).
	commit *api.CommitRevisionRequest
	// size is the plaintext size in bytes.
	size int64
	// sha1 is the lowercase hex SHA-1 digest of the plaintext.
	sha1 string
}

// Send creates the draft file, uploads the encrypted block, and commits the
// revision. On a name conflict it returns the wrapped [*api.ConflictError]
// and never overwrites; on any later failure or cancellation it deletes the
// draft. Send may be called again after an error that left no draft, such as
// a conflict the caller has since resolved.
func (p *Prepared) Send(ctx context.Context) (Result, error) {

	c := p.client
	d, err := c.createDraftFile(ctx, p.file)
	if err != nil {
		return Result{}, err
	}

	t := p.file.target
	if len(p.blocks) > 0 {
		if err := c.sendBatch(ctx, t, d, p.blocks); err != nil {
			return Result{}, c.fail(ctx, t, d, err)
		}
	}

	if err := c.commit(ctx, t, d, p.commit); err != nil {
		return Result{}, err
	}

	entry := p.file.entry(d, p.manifest, p.commit)
	c.nodes.Put(entry)

	return c.result(&entry.Node, d, p.manifest, p.size, p.sha1), nil
}

// Size returns the plaintext size in bytes.
func (p *Prepared) Size() int64 { return p.size }

// EncryptedSize returns the size in bytes of the encrypted block Send
// uploads; zero for an empty file.
func (p *Prepared) EncryptedSize() int64 { return p.manifest.encryptedSize }
