# Test vectors

Everything an implementation must agree with, stored as text. Binary data
is ASCII armor, or hex or base64 inside JSON; never a `.bin` file.

Each vector is a folder holding `vector.json` with the fields `id`,
`source`, `description`, `kind`, `inputs` and `expected`. Vectors never
change: a test that disagrees with a vector is a bug in the code. A vector
can be retired only with a note here saying why.

## Kinds

| Kind | Inputs | Expected |
|---|---|---|
| `structure` | `armored` (an armored block) or `cleartext` (a cleartext signed message), optionally `binary_hex` (the source's hex dump of the same packets, which must parse to the same values; its header format may differ from the armor's) | `packets`: one object per packet with the fields the source states (tag, version, lengths, fingerprints, algorithm IDs); for cleartext also `text` |
| `armor` | `armored` | `type`, `data_hex`, and `checksum` (whether a CRC24 line is present) |
| `s2k` | `passphrase`, `specifier_hex` (an S2K Specifier's wire form), `key_size` | `key_hex` |
| `key-wrap` | `kek_hex`, `key_data_hex` | `wrapped_hex` (RFC 3394 AES key wrap) |
| `seipd` | `armored` (a message with a SEIPD packet), `session_key_hex` | `version`, `cipher`, and `plaintext_hex` (the decrypted packets) or `error` (`unsupported`); v2 may add `message_key_hex` and `iv_hex` from HKDF |
| `x25519` | `private_native_hex`, `public_native_hex` (RFC 7748 forms) | `shared_hex` |
| `ecdh` | `key` (an armored throwaway secret key with a Curve25519Legacy ECDH subkey), `armored` (a message to it) | `pkesk_version`, `cipher`, `session_key_hex` |
| `eddsa-legacy` | `key` (an armored public key or throwaway secret key), `data`, `signature` (an armored detached binary signature) | `valid`, and when the source gives them `hashed_hex` (data and hash trailer) and `digest_hex` |
| `decompress` | `armored` (a message whose first packet is a Compressed Data packet) | `algorithm`, `decompressed_hex` |
| `key` | `key` (an armored transferable key), optionally `passphrase` to unlock it with | `primary` and `subkeys`, each with `fingerprint`, `version`, `algorithm`, and when the source states them `flags` and `valid` (a self-signature binds it); `user_ids` when stated; or `error` |
| `decrypt` | `key` (an armored throwaway secret key), optionally `passphrase`, `armored` (a message to it), optionally `verifier` (the key to check an inline signature with) | `data_hex`, `session_key_hex`, `cipher`, `aead` (0 for v1 SEIPD), `verification` (empty when a signature verified, or the error that says why not); or `error` |
| `detached` | `key`, `data`, `signature` (an armored detached signature) | `signature_type`, and `error` unless the signature verifies |
| `cleartext` | `key`, `cleartext` (a cleartext signed message) | `text` (what the signature covers: trailing whitespace dropped, as the signer's own verify command prints it), or `error` |
| `blowfish` | `key_hex`, `plaintext_hex` (8 bytes) | `ciphertext_hex` (8 bytes, Blowfish ECB) |
| `bcrypt` | `password_hex`, `setting` (29-byte `$2a$`/`$2b$`/`$2y$` prefix) | `hash` (60-byte bcrypt hash), or `error` (`unsupported`) |
| `srp` | `version` (3 or 4), `password`, `salt_base64`, `signed_modulus`, `server_ephemeral_base64`, `client_secret_hex` (little-endian client exponent) | `modulus_base64`, `client_ephemeral_base64`, `client_proof_base64`, `server_proof_base64` |
| `key-passphrase` | `password`, `salt_base64` (16-byte raw key salt) | `mailbox_password` (60-byte `$2y$10$` hash), `key_passphrase` (trailing 31 bytes) |
| `proton-golden` | one Proton Drive file as stored: `parent_key_armored` and `parent_passphrase` (the parent folder's throwaway key), `parent_hash_key_base64`, `signer_public_key_armored`, the node key with its armored passphrase and passphrase signature, `name_armored`, `name_hash`, `content_key_packet_base64` and its signature, `xattr_armored`, `manifest_signature_armored`, and `blocks` (each with `index`, `ciphertext_base64`, `hash_base64` and `enc_signature`) | `name`, `size`, `sha1` (of the plaintext), `content_key_pkesk_version`, `block_seipd_version`, `node_key_supports_aead`, optionally `model` |

Expected errors are named by the text of package pgp's sentinels:
`unsupported`, `malformed`, `integrity`, `bad signature`, `bad passphrase`,
`key not found`, `unsigned` and `locked`. `internal/pgp/pgptest` runs every
OpenPGP kind against any implementation. Facts that depend on what an
implementation supports, such as whether a v6 key's self-signatures verify,
are left out of the vectors.

## Sources

| Folder | Source | License and attribution |
|---|---|---|
| `rfc/` (`rfc9580-*`) | RFC 9580 Appendix A, the armored samples and the packet hex dumps in A.1, A.2, A.8.1, A.8.3, A.9 to A.11, and the intermediate values in A.2 (hashed data and digest) and A.9 to A.11 (derived S2K keys, session keys, HKDF outputs, plaintexts), and the fingerprints the RFC states for the A.1 key and the A.3 certificate. Expected values come from the RFC's text and hex annotations, not from this code | Copyright (c) 2024 IETF Trust and the persons identified as the document authors (P. Wouters, D. Huigens, J. Winter, Y. Niibe). Code components are under the Revised BSD License, per the IETF Trust Legal Provisions |
| `rfc/` (`rfc3394-*`) | RFC 3394 §4.1 to §4.6, the AES key wrap samples | Copyright (C) The Internet Society (2002) (J. Schaad, R. Housley) |
| `rfc/` (`rfc7748-*`) | RFC 7748 §6.1, the X25519 key agreement sample | Copyright (c) 2016 IETF Trust and the persons identified as the document authors (A. Langley, M. Hamburg, S. Turner). Code components are under the Revised BSD License, per the IETF Trust Legal Provisions |
| `gnupg/` | Generated with GnuPG 2.4.9, an implementation independent of this one: armor (`gpg --enarmor`, pinning the CRC24 checksum), S2K keys (`gpg --symmetric` with each S2K mode and hash; the key is the session key `gpg --show-session-key` prints for a SKESK without an encrypted session key), v1 SEIPD messages (plaintext from `sq packet decrypt --session-key`), ECDH and EdDSA with a throwaway key (`gpg --quick-gen-key ed25519` plus a `cv25519` subkey, no passphrase), and compressed messages (decompressed with Python's zlib); for F4, a passphrase-protected key (`gpg --export-secret-keys`), signed and unsigned messages (session keys from `gpg --show-session-key`), text, binary and SHA-1 detached signatures, and cleartext signed messages (text from `gpg --decrypt`); for RSA, throwaway RSA 2048, 4096 and 1024 keys (`gpg --quick-gen-key rsa2048` plus `--quick-add-key rsa2048 encr`, the 2048 one with a passphrase), messages to them (`gpg --rfc4880 --compress-algo none --encrypt`, one also signed, one with a bit of the PKESK changed), and detached signatures with SHA-256, SHA-512 and SHA-1. Key facts come from `sq inspect`. A few vectors change one octet or one word of another vector's data, or check it against the wrong key or line endings, and say so in their `source`. Each vector's `source` names the command | Generated data; no license applies. The keys are throwaway test keys made for these vectors |
| `sq/` | Generated with Sequoia's `sq` 1.4.1: ECDH with v3 and v6 PKESKs, a v1 SEIPD message, and an EdDSA signature, with a throwaway key (`sq key generate --profile rfc4880 --cipher-suite cv25519 --without-password`) and the GnuPG throwaway key. Session keys come from `sq decrypt --dump-session-key`. For F4: v4 keys, unprotected and passphrase-protected, and a v6 key (`--profile rfc9580`), with facts from `sq inspect`; an inline-signed message, an OCB message, a detached signature by a signing subkey, and a cleartext signed message (text from `sq verify --cleartext`) | Generated data; no license applies. The keys are throwaway test keys made for these vectors |
| `proton-golden/` | Files uploaded to a throwaway Proton account by other clients, then read back with `neutron debug capture --throwaway-account`: `cli-0.9.0-*` by Proton's official CLI (`cli-drive@0.9.0`, SDK `js@0.22.2`) and `web-2026-12-02-*` by the Proton Drive web app on 2026-12-02. `web-2026-12-02-renamed.txt` was renamed and `web-2026-12-02-move-me.txt` moved in the web app after upload, as their descriptions say. `cryptomodeltest` decrypts and verifies each one byte for byte | Captured data; no license applies. The keys belong to a throwaway account made for these vectors |
| `published/` | Published test vectors from upstream crypto specifications and reference implementations: Bruce Schneier's Blowfish vectors (`vectors.txt`), OpenBSD / Damien Miller bcrypt vectors, Openwall `crypt_blowfish` / John the Ripper `BF_common.c` vectors (`$2a$`, `$2b$`, `$2y$`, `$2x$`, 8-bit bytes and 72-byte boundary), `golang.org/x/crypto/bcrypt` 57-byte key vector, and `ProtonMail/go-srp` (`hash_test.go`, `srp_test.go` `TestSRPauth`) plus `rclone/go-proton-api` (`salt_types.go`) key-passphrase derivation | Schneier Blowfish vectors are public domain; OpenBSD/Miller and `golang.org/x/crypto` vectors are BSD-licensed; Openwall `crypt_blowfish` vectors are public domain; `ProtonMail/go-srp` and `rclone/go-proton-api` are MIT-licensed (Copyright (c) 2019 Proton Technologies AG) |

Real account keys never go into these vectors; only throwaway keys made
for testing do.
