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

## Sources

| Folder | Source | License and attribution |
|---|---|---|
| `rfc/` (`rfc9580-*`) | RFC 9580 Appendix A, the armored samples and the packet hex dumps in A.1, A.2, A.8.1, A.8.3, A.9 to A.11, and the intermediate values in A.2 (hashed data and digest) and A.9 to A.11 (derived S2K keys, session keys, HKDF outputs, plaintexts). Expected values come from the RFC's text and hex annotations, not from this code | Copyright (c) 2024 IETF Trust and the persons identified as the document authors (P. Wouters, D. Huigens, J. Winter, Y. Niibe). Code components are under the Revised BSD License, per the IETF Trust Legal Provisions |
| `rfc/` (`rfc3394-*`) | RFC 3394 §4.1 to §4.6, the AES key wrap samples | Copyright (C) The Internet Society (2002) (J. Schaad, R. Housley) |
| `rfc/` (`rfc7748-*`) | RFC 7748 §6.1, the X25519 key agreement sample | Copyright (c) 2016 IETF Trust and the persons identified as the document authors (A. Langley, M. Hamburg, S. Turner). Code components are under the Revised BSD License, per the IETF Trust Legal Provisions |
| `gnupg/` | Generated with GnuPG 2.4.9, an implementation independent of this one: armor (`gpg --enarmor`, pinning the CRC24 checksum), S2K keys (`gpg --symmetric` with each S2K mode and hash; the key is the session key `gpg --show-session-key` prints for a SKESK without an encrypted session key), v1 SEIPD messages (plaintext from `sq packet decrypt --session-key`), ECDH and EdDSA with a throwaway key (`gpg --quick-gen-key ed25519` plus a `cv25519` subkey, no passphrase), and compressed messages (decompressed with Python's zlib). Each vector's `source` names the command | Generated data; no license applies. The keys are throwaway test keys made for these vectors |
| `sq/` | Generated with Sequoia's `sq` 1.4.1: ECDH with v3 and v6 PKESKs, a v1 SEIPD message, and an EdDSA signature, with a throwaway key (`sq key generate --profile rfc4880 --cipher-suite cv25519 --without-password`) and the GnuPG throwaway key. Session keys come from `sq decrypt --dump-session-key` | Generated data; no license applies. The keys are throwaway test keys made for these vectors |

Real account keys never go into these vectors; only throwaway keys made
for testing do.
