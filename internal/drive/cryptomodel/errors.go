package cryptomodel

import "errors"

// ErrInvalidName reports a Proton Drive node name that violates Proton's
// cross-client filename rules.
var ErrInvalidName = errors.New("invalid name")

// ErrInvalidVerifierCode reports a block verification challenge that is not
// exactly 32 bytes long.
var ErrInvalidVerifierCode = errors.New("invalid verifier code")

// ErrInvalidDigest reports a block digest that is not a 32-byte SHA-256
// hash.
var ErrInvalidDigest = errors.New("invalid digest")

// ErrInvalidHashKey reports an empty folder name-hash key.
var ErrInvalidHashKey = errors.New("invalid hash key")

// ErrXAttrTooLarge reports an armored XAttr message exceeding Proton's
// 65,535-character limit.
var ErrXAttrTooLarge = errors.New("xattr too large")

// ErrTrialDecryptFailed reports a block whose trial decryption did not
// match its plaintext after retrying.
var ErrTrialDecryptFailed = errors.New("trial decrypt failed")

// ErrMalformedXAttr reports an XAttr payload that could not be parsed as
// valid JSON or carries invalid field types.
var ErrMalformedXAttr = errors.New("malformed xattr")

// ErrUncompressedXAttr reports an XAttr payload that lacked OpenPGP
// compression when compressed XAttr was required.
var ErrUncompressedXAttr = errors.New("uncompressed xattr")
