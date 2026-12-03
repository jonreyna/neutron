// Package cryptomodel implements Proton Drive's cryptographic model behind
// a single [Interface], built on [internal/pgp] and the Go standard library.
//
// [Model] implements the current Proton Drive OpenPGP model ("openpgp-v1.5",
// writer format version 2, tracking ProtonDriveApps/sdk at js/v0.25.0):
//   - File node keys are v4 EdDSALegacy + Curve25519Legacy keys advertising
//     SEIPDv2 (AES-256-GCM) and locked with iterated-and-salted S2K at
//     count byte 96, as Proton's web app and CLI lock them (never Argon2).
//     Folder node keys never advertise AEAD.
//   - File content session keys use AES-256-GCM wrapped in a v6 PKESK for
//     AEAD file keys, or legacy AES-256-CFB wrapped in a v3 PKESK for legacy
//     file keys. New revisions automatically match the file's existing
//     session key format.
//   - Names, node passphrases, folder hash keys, XAttr, and encrypted block
//     signatures always stay non-AEAD (v3 PKESK + v1 SEIPD).
//   - Block encryption performs a trial decrypt to catch memory bit flips,
//     computes SHA-256 block digests and XOR verifier tokens, and signs
//     manifests over concatenated raw 32-byte block digests.
//   - Extended attributes (XAttr) are compressed with ZLIB before encryption
//     and validated against Proton's 65,535-character limit.
//
// [WriterIdentity] and [KnownQuirks] track provenance and known-bad writer
// quirks for future remediation without losing backwards read compatibility.
package cryptomodel
