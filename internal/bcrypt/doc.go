// Package bcrypt implements the OpenBSD bcrypt password hash (Provos and
// Mazieres, 1999) and its underlying Blowfish block cipher using only the Go
// standard library.
//
// Proton uses bcrypt with the $2y$10$ prefix and the bcrypt base64 alphabet
// (./A-Za-z0-9, unpadded) both for SRP password hashing and for deriving the
// mailbox and key passphrases from per-key salts. [Hash] accepts $2a$, $2b$
// and $2y$ settings; [Compare] checks a password against a hash in constant
// time; [EncodeBase64] and [DecodeBase64] convert between raw salt bytes and
// bcrypt's base64 encoding.
//
// Passwords longer than 72 bytes are truncated to their first 72 bytes,
// matching OpenBSD $2b$, Openwall $2y$ and Proton's bcrypt implementation.
// Bytes with the high bit set are treated as unsigned.
package bcrypt
