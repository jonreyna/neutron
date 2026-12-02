// Package cfb implements OpenPGP's CFB mode and the version 1 Symmetrically
// Encrypted and Integrity Protected Data packet built on it (RFC 9580
// §5.13.1).
//
// [NewEncrypter] and [NewDecrypter] return plain CFB streams with full
// block feedback and no resynchronization, which secret key protection
// uses (S2K usage 254). They replace the standard library's deprecated
// [cipher.NewCFBEncrypter] and [cipher.NewCFBDecrypter].
//
// [Seal] and [Open] encrypt and decrypt a v1 SEIPD body: a random prefix
// whose last two octets repeat, the plaintext packets, and a Modification
// Detection Code (the SHA-1 of everything before it). [AppendSeal]
// appends the whole framed packet instead, encrypting the plaintext
// parts in place in the caller's buffer. Open checks the MDC
// in constant time and returns [ErrIntegrity], with no plaintext, when it
// fails. It ignores the repeated prefix octets: RFC 9580 forbids using
// them as a quick check, which would leak a decryption oracle.
package cfb
