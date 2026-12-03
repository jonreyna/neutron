package download

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/pgp"
)

// Reader streams verified, decrypted plaintext bytes from a Proton Drive
// file revision. Callers must call Close to clear the decrypted content
// session key from memory.
type Reader struct {
	// downloadBlock downloads one encrypted block payload using the Open
	// call's context and API client.
	downloadBlock func(bareURL, token string) ([]byte, error)
	// crypto decrypts and integrity-checks each block.
	crypto cryptomodel.Interface
	// contentKey holds the unlocked file content session key cleared on Close.
	contentKey *pgp.SessionKey
	// attrs holds the file's decrypted attributes.
	attrs Attributes
	// manifestVerifyErr holds the best-effort manifest verification status.
	manifestVerifyErr error
	// blocks holds the ordered blocks required for this read range.
	blocks []api.BlockInfo
	// nextBlock is the index into blocks of the next block to download.
	nextBlock int
	// skip is the number of leading plaintext bytes still to discard.
	skip int64
	// remaining is the maximum bytes left to deliver, or -1 for unbounded.
	remaining int64
	// buf holds unread decrypted bytes from the most recently fetched block.
	buf []byte
	// closed reports whether Close has been called.
	closed bool
}

// Attributes returns the decrypted attributes of the opened file revision.
func (r *Reader) Attributes() Attributes { return r.attrs }

// ManifestVerifyErr returns the best-effort signature verification status of
// the revision's block manifest computed when the file was opened.
func (r *Reader) ManifestVerifyErr() error { return r.manifestVerifyErr }

// Read copies up to len(p) verified plaintext bytes into p.
func (r *Reader) Read(p []byte) (int, error) {

	if r.closed || r.remaining == 0 {
		return 0, io.EOF
	}

	if len(p) == 0 {
		return 0, nil
	}

	for len(r.buf) == 0 {
		if err := r.fillBuffer(); err != nil {
			return 0, err
		}
	}

	limit := len(p)
	if r.remaining > 0 && int64(limit) > r.remaining {
		limit = int(r.remaining)
	}

	n := copy(p[:limit], r.buf)
	r.buf = r.buf[n:]
	if r.remaining > 0 {
		r.remaining -= int64(n)
	}

	return n, nil
}

// Close releases buffered plaintext and clears the decrypted content session
// key from memory.
//
//nolint:unparam // implements io.Closer
func (r *Reader) Close() error {

	if r.closed {
		return nil
	}

	r.closed = true
	clear(r.buf)
	r.buf = nil
	r.blocks = nil

	if r.contentKey != nil {
		clear(r.contentKey.Key)
		r.contentKey = nil
	}

	return nil
}

// fillBuffer downloads, verifies, and decrypts blocks until r.buf has unread
// bytes or the block list is exhausted.
func (r *Reader) fillBuffer() error {

	for r.nextBlock < len(r.blocks) {
		blk := &r.blocks[r.nextBlock]
		r.nextBlock++

		plain, err := r.fetchAndDecryptBlock(blk)
		if err != nil {
			return err
		}

		plain = r.consumeSkip(plain)
		if len(plain) > 0 {
			r.buf = plain
			return nil
		}
	}

	return io.EOF
}

// consumeSkip trims leading bytes covered by r.skip from plain.
func (r *Reader) consumeSkip(plain []byte) []byte {

	if r.skip <= 0 {
		return plain
	}

	if int64(len(plain)) <= r.skip {
		r.skip -= int64(len(plain))
		return nil
	}

	trimmed := plain[r.skip:]
	r.skip = 0

	return trimmed
}

// fetchAndDecryptBlock downloads one encrypted block, checks its SHA-256
// digest against blk.Hash, and decrypts it with r.contentKey.
func (r *Reader) fetchAndDecryptBlock(blk *api.BlockInfo) ([]byte, error) {

	expected, err := decodeBlockDigest(blk.Hash)
	if err != nil {
		return nil, fmt.Errorf("block %d hash: %w", blk.Index, err)
	}

	ciphertext, err := r.downloadBlock(blk.BareURL, blk.Token)
	if err != nil {
		return nil, fmt.Errorf("download block %d: %w", blk.Index, err)
	}

	sum := sha256.Sum256(ciphertext)
	if !bytes.Equal(sum[:], expected) {
		return nil, fmt.Errorf("%w: block %d", ErrBlockDigestMismatch, blk.Index)
	}

	plain, err := r.crypto.DecryptBlock(ciphertext, r.contentKey)
	if err != nil {
		return nil, fmt.Errorf("decrypt block %d: %w", blk.Index, err)
	}

	return plain, nil
}

// decodeBlockDigest decodes a base64 SHA-256 block hash into 32 raw bytes.
func decodeBlockDigest(encoded string) ([]byte, error) {

	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidBlockHash, err)
	}

	if len(raw) != sha256.Size {
		return nil, fmt.Errorf("%w: got %d bytes, want %d", ErrInvalidBlockHash, len(raw), sha256.Size)
	}

	return raw, nil
}
