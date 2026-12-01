// Package armor reads and writes OpenPGP ASCII Armor (RFC 9580 §6) and
// the framing of cleartext signed messages (RFC 9580 §7).
//
// [Decode] reads the first armored [Block] in some text and [Encode]
// writes one. The CRC24 checksum line is optional: RFC 9580 says writers
// should leave it out unless a reader needs it. Decode checks it when it
// is present and records whether it was in [Block.Checksum], which Encode
// honors, so a block round-trips.
//
// [DecodeCleartext] splits a cleartext signed message into its text,
// with dash-escaping removed, and its armored signature. It doesn't
// verify anything; package pgp does that.
package armor
