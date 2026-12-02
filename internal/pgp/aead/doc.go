// Package aead implements the version 2 Symmetrically Encrypted and
// Integrity Protected Data packet (RFC 9580 §5.13.2): chunked AEAD with a
// message key and IV derived from the session key by HKDF-SHA256.
//
// [Seal] encrypts plaintext packets into a [packet.SEIPD] with a fresh
// salt, and [Open] decrypts one. [AppendSeal] writes the same packet,
// framed, straight into a caller's buffer, taking the plaintext in parts
// and sealing each chunk in place, so encrypting a block allocates only
// its output. Only GCM, the mode Proton Drive uses, is
// supported; EAX and OCB return [packet.ErrUnsupported].
//
// Open authenticates every chunk and the final tag, which covers the
// total length, before it returns anything, so a changed, reordered or
// truncated packet returns [ErrIntegrity] and never partial plaintext.
// Whole packets are held in memory, which suits Proton Drive's blocks of
// at most 4 MiB.
package aead
