package upload

import (
	"context"
	"crypto/sha1" //nolint:gosec // G505: Proton Drive XAttr.Common.Digests.SHA1 requires SHA-1
	"encoding/hex"
	"fmt"
	"hash"
	"os"

	"github.com/jonreyna/neutron/internal/syncx"
)

// uploadStream uploads f (larger than [BlockSize]) as a new file, reading
// and encrypting blocks while earlier ones are on the network.
func (c *Client) uploadStream(
	ctx context.Context,
	parentID string,
	name string,
	f *os.File,
	o *Options,
	snap fileSnapshot,
) (Result, error) {

	nf, err := c.newFileFor(ctx, parentID, name, f, o, snap.size)
	if err != nil {
		return Result{}, err
	}

	d, err := c.createDraftFile(ctx, nf)
	if err != nil {
		return Result{}, err
	}

	out, err := c.streamAndCommit(ctx, nf.target, d, f, o, snap)
	if err != nil {
		return Result{}, err
	}

	entry := nf.entry(d, out.manifest, out.commit)
	c.nodes.Put(entry)

	return c.result(&entry.Node, d, out.manifest, snap.size, out.sha1), nil
}

// streamAndCommit reads, encrypts, and uploads f into draft d, then commits
// it. One goroutine reads and encrypts up to c.encryptAhead blocks ahead;
// another requests URLs and sends them. Any failure or cancellation rolls d
// back.
func (c *Client) streamAndCommit(
	ctx context.Context,
	t *target,
	d *draft,
	f *os.File,
	o *Options,
	snap fileSnapshot,
) (*streamOutcome, error) {

	g, gctx := syncx.NewGroup(ctx)
	blocks := make(chan pendingBlock, c.encryptAhead)

	var digest string
	var m *manifest

	g.Go(func() error {

		sum, err := c.produceBlocks(gctx, t, f, snap, blocks)
		digest = sum

		return err
	})
	g.Go(func() error {

		got, err := c.sendBlocks(gctx, t, d, blocks, blockCount(snap.size))
		m = got

		return err
	})

	if err := g.Wait(); err != nil {
		return nil, c.fail(ctx, t, d, err)
	}

	commit, err := c.commitRequest(t, m, snap.size, digest, snap.mtime(o))
	if err != nil {
		return nil, c.fail(ctx, t, d, err)
	}

	if err := c.commit(ctx, t, d, commit); err != nil {
		return nil, err
	}

	return &streamOutcome{manifest: m, sha1: digest, commit: commit}, nil
}

// produceBlocks reads f block by block, hashing and encrypting each, and
// sends them to out in index order. It closes out when done, checks that f
// did not change, and returns the plaintext SHA-1.
func (c *Client) produceBlocks(
	ctx context.Context,
	t *target,
	f *os.File,
	snap fileSnapshot,
	out chan<- pendingBlock,
) (string, error) {

	defer close(out)

	h := sha1.New() //nolint:gosec // G401: Proton Drive XAttr.Common.Digests.SHA1 requires SHA-1
	for index := 1; index <= blockCount(snap.size); index++ {
		off := int64(index-1) * BlockSize

		b, err := c.readAndEncrypt(t, f, index, off, min(BlockSize, snap.size-off), h)
		if err != nil {
			return "", err
		}

		select {
		case out <- b:
		case <-ctx.Done():
			return "", fmt.Errorf("stop reading at block %d: %w", index, context.Cause(ctx))
		}
	}

	if err := snap.verify(f); err != nil {
		return "", err
	}

	return hex.EncodeToString(h.Sum(nil)), nil
}

// readAndEncrypt reads n bytes of f at off into a pooled buffer, adds them
// to h, and encrypts them as block index. The buffer goes back to the pool
// before returning; the encrypted block never refers to it.
func (c *Client) readAndEncrypt(
	t *target,
	f *os.File,
	index int,
	off int64,
	n int64,
	h hash.Hash,
) (pendingBlock, error) {

	bufp, ok := c.buffers.Get().(*[]byte)
	if !ok {
		buf := make([]byte, BlockSize)
		bufp = &buf
	}

	defer c.buffers.Put(bufp)

	buf := (*bufp)[:n]
	if err := readFullAt(f, buf, off); err != nil {
		return pendingBlock{}, err
	}

	h.Write(buf)

	return c.encryptBlock(t, index, buf)
}
