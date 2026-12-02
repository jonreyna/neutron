// Package srp implements Proton's Secure Remote Password (SRP-6a) login
// handshake and per-key passphrase derivation using only the Go standard
// library, [internal/bcrypt] and [internal/pgp].
//
// Proton sends a 2048-bit safe prime modulus inside a cleartext-signed
// OpenPGP message signed by [ModulusPublicKey]. [VerifyModulus] checks that
// signature and validates the modulus parameters (2048 bits, congruent to
// 3 mod 8, safe prime, generator 2). [Prove] takes a [Challenge] and
// computes client ephemerals and proofs ([Proofs]); [Proofs.VerifyServer]
// checks the server proof in constant time. [Verifier] and [ServerSession]
// compute verifiers and run server-side handshakes for offline tests.
//
// [HashPassword] implements Proton's password hashing for auth versions 3
// and 4 (bcrypt $2y$10$ followed by expanded SHA-512). Older auth versions
// return [ErrUnsupported]. [MailboxPassword] and [KeyPassphrase] derive the
// bcrypt mailbox hash and 31-byte salted key passphrase from a 16-byte key
// salt.
//
// Protocol details follow ProtonMail/go-srp (MIT) and rclone/go-proton-api
// (MIT).
package srp
