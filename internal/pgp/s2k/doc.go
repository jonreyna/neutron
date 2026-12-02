// Package s2k derives symmetric keys from passphrases with OpenPGP
// String-to-Key specifiers (RFC 9580 §3.7.1).
//
// [Derive] takes a parsed [packet.S2K], whose wire form package packet
// reads and writes, and returns key material of the size the cipher
// needs. It supports the Simple, Salted, and Iterated and Salted types.
// Argon2 returns [packet.ErrUnsupported] until the plan's Argon2 gate
// asks for it.
//
// Package pgp uses it to unlock secret keys; Proton Drive never encrypts
// messages to passphrases.
package s2k
