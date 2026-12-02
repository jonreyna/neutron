// Package deflate compresses and decompresses the contents of OpenPGP
// Compressed Data packets (RFC 9580 §5.6): ZIP (raw DEFLATE, RFC 1951),
// ZLIB (RFC 1950) and Uncompressed. BZip2 returns
// [packet.ErrUnsupported].
//
// [Compress] reuses pooled compressors, reset between uses, since a new
// DEFLATE compressor allocates about 1 MB; the output is the same as a
// new writer's.
//
// [Decompress] takes a limit and returns [ErrTooLarge] instead of
// growing past it, so a small packet that expands enormously can't
// exhaust memory. Proton Drive compresses XAttr and some messages from
// other clients arrive compressed.
package deflate
