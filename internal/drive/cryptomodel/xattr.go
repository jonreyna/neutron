package cryptomodel

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// XAttr holds the structured Proton Drive extended attributes for a file
// revision or folder.
type XAttr struct {
	// ModificationTime is the file or folder's UTC modification timestamp.
	ModificationTime time.Time
	// HasModificationTime reports whether ModificationTime is present.
	HasModificationTime bool
	// Size is the plaintext file size in bytes (files only).
	Size int64
	// HasSize reports whether Size is present (distinguishing a 0-byte file
	// from a folder without Size).
	HasSize bool
	// BlockSizes holds the plaintext byte lengths of each uploaded block in
	// index order. A non-nil empty slice encodes as [] for empty files; nil
	// omits BlockSizes (used for folders).
	BlockSizes []int64
	// SHA1 is the lowercase hex SHA-1 digest of the file's plaintext, or
	// empty for folders.
	SHA1 string
}

const (
	// xattrTimeLayout matches JavaScript's Date.prototype.toISOString()
	// format written by Proton Drive's official SDK.
	xattrTimeLayout = "2006-01-02T15:04:05.000Z"
	// EmptyFileSHA1 is the lowercase hex SHA-1 digest of a zero-byte file,
	// carried in XAttr.Common.Digests.SHA1 on empty-file commits.
	EmptyFileSHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
	// MaxXAttrChars is Proton Drive's maximum allowed length of an armored
	// encrypted XAttr string (exceeding it fails with HTTP 422 Code 2024).
	MaxXAttrChars = 65535
)

// EncodeXAttr serializes x into Proton's canonical XAttr JSON format.
func EncodeXAttr(x *XAttr) ([]byte, error) {

	if x == nil {
		return nil, fmt.Errorf("%w: nil xattr", ErrMalformedXAttr)
	}

	common, err := buildXAttrCommon(x)
	if err != nil {
		return nil, err
	}

	raw, err := json.Marshal(xattrDocument{Common: common})
	if err != nil {
		return nil, fmt.Errorf("encode xattr json: %w", err)
	}

	return raw, nil
}

// buildXAttrCommon validates x and constructs its wire xattrCommon payload.
func buildXAttrCommon(x *XAttr) (*xattrCommon, error) {

	common := &xattrCommon{}
	if x.HasModificationTime || !x.ModificationTime.IsZero() {
		common.ModificationTime = x.ModificationTime.UTC().Format(xattrTimeLayout)
	}

	if x.HasSize {
		if x.Size < 0 {
			return nil, fmt.Errorf("%w: negative size %d", ErrMalformedXAttr, x.Size)
		}

		size := x.Size
		common.Size = &size
	}

	if x.BlockSizes != nil {
		sizes, err := validateBlockSizes(x.BlockSizes)
		if err != nil {
			return nil, err
		}

		common.BlockSizes = &sizes
	}

	if sha1 := strings.TrimSpace(x.SHA1); sha1 != "" {
		common.Digests = &xattrDigests{SHA1: strings.ToLower(sha1)}
	}

	return common, nil
}

// DecodeXAttr parses Proton's XAttr JSON into [XAttr]. Missing optional
// fields (such as ModificationTime in rclone#10467-style data) and legacy
// zero BlockSizes entries (such as [0] on empty files or [4194304, 0] on
// exact block-size multiples) are accepted cleanly.
func DecodeXAttr(raw []byte) (XAttr, error) {

	var doc xattrDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return XAttr{}, fmt.Errorf("%w: %w", ErrMalformedXAttr, err)
	}

	if doc.Common == nil {
		return XAttr{}, nil
	}

	return parseXAttrCommon(doc.Common)
}

// parseXAttrCommon converts and validates wire xattrCommon fields.
func parseXAttrCommon(c *xattrCommon) (XAttr, error) {

	var out XAttr
	if c.ModificationTime != "" {
		parsed, err := time.Parse(time.RFC3339Nano, c.ModificationTime)
		if err != nil {
			return XAttr{}, fmt.Errorf("%w: mtime %q: %w", ErrMalformedXAttr, c.ModificationTime, err)
		}

		out.ModificationTime = parsed.UTC()
		out.HasModificationTime = true
	}

	if c.Size != nil {
		if *c.Size < 0 {
			return XAttr{}, fmt.Errorf("%w: negative size %d", ErrMalformedXAttr, *c.Size)
		}

		out.Size = *c.Size
		out.HasSize = true
	}

	if c.BlockSizes != nil {
		sizes, err := decodeBlockSizes(*c.BlockSizes)
		if err != nil {
			return XAttr{}, err
		}

		out.BlockSizes = sizes
	}

	if c.Digests != nil && c.Digests.SHA1 != "" {
		out.SHA1 = strings.ToLower(strings.TrimSpace(c.Digests.SHA1))
	}

	return out, nil
}

// decodeBlockSizes validates decoded XAttr BlockSizes, rejecting negative
// entries and dropping zero entries written by older Proton Drive clients
// for empty files ([0]) and exact block-size multiples ([4194304, 0]).
func decodeBlockSizes(sizes []int64) ([]int64, error) {

	out := make([]int64, 0, len(sizes))
	for _, blockSize := range sizes {
		if blockSize < 0 {
			return nil, fmt.Errorf("%w: negative block size %d", ErrMalformedXAttr, blockSize)
		}

		if blockSize == 0 {
			continue
		}

		out = append(out, blockSize)
	}

	return out, nil
}

// validateBlockSizes clones sizes and rejects any non-positive entry.
func validateBlockSizes(sizes []int64) ([]int64, error) {

	out := slices.Clone(sizes)
	for _, bs := range out {
		if bs <= 0 {
			return nil, fmt.Errorf("%w: non-positive block size %d", ErrMalformedXAttr, bs)
		}
	}

	return out, nil
}

// SortLegacyBlockSizes sorts x.BlockSizes descending to normalize XAttr
// records written by pre-2025 Windows Proton Drive clients.
func SortLegacyBlockSizes(x *XAttr) {

	if x == nil || len(x.BlockSizes) <= 1 {
		return
	}

	slices.SortFunc(x.BlockSizes, func(a, b int64) int {
		return cmp.Compare(b, a)
	})
}
