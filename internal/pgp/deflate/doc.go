// Package deflate compresses and decompresses the contents of OpenPGP
// Compressed Data packets (RFC 9580 §5.6): ZIP (raw DEFLATE, RFC 1951),
// ZLIB (RFC 1950) and Uncompressed. BZip2 returns
// [packet.ErrUnsupported].
//
// [Decompress] takes a limit and returns [ErrTooLarge] instead of
// growing past it, so a small packet that expands enormously can't
// exhaust memory. Proton Drive compresses XAttr and some messages from
// other clients arrive compressed.
package deflate
