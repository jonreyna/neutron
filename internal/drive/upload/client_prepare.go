package upload

import (
	"context"
	"crypto/sha1" //nolint:gosec // G505: Proton Drive XAttr.Common.Digests.SHA1 requires SHA-1
	"encoding/hex"
	"fmt"
	"os"
)

// Prepare reads f (at most [BlockSize] bytes) once into an exact-size buffer,
// computes its SHA-1, and generates the file keys, encrypted name, encrypted
// block, XAttr, and manifest signature for a new file named name in folder
// parentID, all before any upload request. The plaintext buffer is dropped
// before Prepare returns.
//
// It returns [ErrTooLarge] for a larger file and [ErrFileChanged] when f's
// size or modification time changed during the read.
func (c *Client) Prepare(
	ctx context.Context,
	parentID string,
	name string,
	f *os.File,
	o *Options,
) (*Prepared, error) {

	snap, err := snapshotOf(f)
	if err != nil {
		return nil, err
	}

	if snap.size > BlockSize {
		return nil, fmt.Errorf("%s: %d bytes: %w", f.Name(), snap.size, ErrTooLarge)
	}

	return c.prepareSnapshot(ctx, parentID, name, f, o, snap)
}

// prepareSnapshot implements [Client.Prepare] for a file already stat'ed
// as snap.
func (c *Client) prepareSnapshot(
	ctx context.Context,
	parentID string,
	name string,
	f *os.File,
	o *Options,
	snap fileSnapshot,
) (*Prepared, error) {

	plaintext := make([]byte, snap.size)
	if err := readFullAt(f, plaintext, 0); err != nil {
		return nil, err
	}

	if err := snap.verify(f); err != nil {
		return nil, err
	}

	sum := sha1.Sum(plaintext) //nolint:gosec // G401: Proton Drive XAttr.Common.Digests.SHA1 requires SHA-1
	digest := hex.EncodeToString(sum[:])

	nf, err := c.newFileFor(ctx, parentID, name, f, o, snap.size)
	if err != nil {
		return nil, err
	}

	m := newManifest(1)
	var blocks []pendingBlock
	if len(plaintext) > 0 {
		b, encErr := c.encryptBlock(nf.target, 1, plaintext)
		if encErr != nil {
			return nil, encErr
		}

		m.add(&b)
		blocks = []pendingBlock{b}
	}

	commit, err := c.commitRequest(nf.target, m, snap.size, digest, snap.mtime(o))
	if err != nil {
		return nil, err
	}

	return &Prepared{
		client:   c,
		file:     nf,
		blocks:   blocks,
		manifest: m,
		commit:   commit,
		size:     snap.size,
		sha1:     digest,
	}, nil
}
