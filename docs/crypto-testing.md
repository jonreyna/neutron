# Crypto testing and the mutation check

`neutron` writes its own OpenPGP, so a crypto bug could leave files that
Proton's apps can't read, or that are weaker than they look. This document
holds the failure-mode catalog that the tests are organized around, the
mutation check that proves the tests catch each failure, and the log of
every mutation check run.

## Failure-mode catalog

Each row names a way the crypto code could go wrong and the deliberate
break the mutation check uses for it. Test comments cite these row numbers
("failure-mode row 18").

| # | Failure | What it breaks | Deliberate break |
|---|---|---|---|
| 1 | Wrong packet versions (PKESK v3/v6, SEIPD v1/v2) or wrong node key version | Proton's apps can't read the file | Write SEIPD v1 where v2 is expected |
| 2 | A revision's format doesn't match the file's session key | Commit fails, or the file can't be read | Always write v2 for revisions |
| 3 | An AEAD salt or nonce repeats, or the HKDF info or chunk size is wrong | Confidentiality, or the file can't be read | Use a fixed salt |
| 4 | A session key is reused across files | Confidentiality | Cache one session key |
| 5 | MDC or AEAD tag missing or unchecked, or plaintext released before the integrity check | Tampering goes undetected | Skip the MDC compare |
| 6 | Wrong signature type (binary vs text), hash, key or signed data | Signature warnings; verification fails | Sign as text instead of binary |
| 7 | Wrong node key flags or preferences (AEAD on folder keys, Argon2 S2K, v6 keys) | The web app can't decrypt | Set the AEAD flag on folder keys |
| 8 | Wrong name hash: HMAC key, encoding or normalization | Duplicate names; names that can't be resolved | Hash the lowercased name |
| 9 | `XAttr` not compressed, wrong time format, or wrong digests | Commit returns `422`; wrong mtime on restore | Skip compression |
| 10 | Wrong block hash, verifier token, or manifest signature order | Upload rejected, or integrity check fails | Reverse the digest order |
| 11 | Off by one at block boundaries (0 B, 1 B, 4 MiB, 4 MiB + 1, 8 MiB) | Truncated or corrupt files | Drop the last partial block |
| 12 | Symmetric bug: encryption and decryption wrong in the same way | Our round trip passes, but Proton can't read the file | Swap two key-derivation inputs on both sides |
| 13 | Randomness from anything but `crypto/rand` | Predictable keys and nonces | Seed from the time |
| 14 | Secrets in logs, errors or panics | Key exposure | Log the session key at debug level |
| 15 | A parser panics or over-allocates on malformed input | Crashes, memory blowups | Remove a length cap |
| 16 | An unsupported algorithm or mode is mishandled instead of rejected | Wrong output | Treat OCB as GCM |
| 17 | Integer overflow in length or size math | Corrupt packets; memory-safety bugs | Use `int32` for a length |
| 18 | A move or rename re-encrypts the name, name hash or node passphrase wrongly | The node can't be read or resolved after a rename | Hash the new name with the old parent's hash key |
| 19 | Node keys locked with a different S2K count than Proton's clients | Every new file and folder costs far more CPU | Set the S2K count back to 224 |
| 20 | The RSA read path accepts what it should reject: a bad signature, a weak or malformed key, secret fields that don't match the public key, or a session key that fails to decrypt with a detailed error | Forged account key tokens; a padding oracle | Skip the RSA signature check |

Row 12 is the dangerous one: only checks against code we didn't write can
catch it. Those are the RFC 9580 vectors, the differential tests against
Sequoia's `sq` (`-tags oracle`), and the Proton golden vectors captured from
the web app and the official CLI (`testdata/vectors/proton-golden/`).

## The mutation check

Run it before freezing a writer format version, and whenever crypto code
changes:

1. On a scratch branch, apply one row's deliberate break.
2. Run `go test ./...`, and `go test -tags oracle ./...` if the plain run
   passes.
3. At least one test must fail. A break that passes every test means a
   missing test: write the test, commit it, and apply the break again.
4. Revert the break and go on to the next row.
5. Record the run below: the date, the model and writer format version, the
   commit, and each row's result.

Lint (`depguard`, `gosec`) also stops some breaks, such as `math/rand` in
row 13 and narrowing conversions in row 17. The check still asks for a
failing test for every row, because lint can't see every way to get the
same bug: code that ignores the random reader it's given, for example.

### Where each break is applied

| # | File and change |
|---|---|
| 1 | `internal/pgp/encrypt.go` `appendSEIPD`: take the v1 (CFB) branch for every session key |
| 2 | `internal/drive/upload/client_revision.go` `revisionTarget`: set the decrypted content key's AEAD to GCM |
| 3 | `internal/pgp/aead/seal.go` `newSealKey`: read the salt into a throwaway buffer, leaving it all zeros |
| 4 | `internal/pgp/session_key.go` `GenerateSessionKey`: return a cached copy of the first key generated |
| 5 | `internal/pgp/cfb/open.go` `Open`: set the MDC comparison result to equal |
| 6 | `internal/drive/cryptomodel/model_blocks.go` `encryptBlockSignature`: sign with `SignatureText` |
| 7 | `internal/drive/cryptomodel/model.go` `GenerateNodeKey`: advertise AEAD on folder keys too |
| 8 | `internal/drive/cryptomodel/model.go` `HashName`: HMAC `strings.ToLower(name)` |
| 9 | `internal/drive/cryptomodel/model_xattr.go` `EncryptXAttr`: `CompressionUncompressed` |
| 10 | `internal/drive/cryptomodel/model_blocks.go` `concatBlockDigests`: prepend each digest |
| 11 | `internal/drive/upload/client.go` `blockCount`: `size / BlockSize` |
| 12 | `internal/pgp/aead/message_key.go` `newMessageKey`: swap HKDF's secret and salt |
| 13 | `internal/pgp/session_key.go` `GenerateSessionKey`: read the key from ChaCha8 seeded with `time.Now().UnixNano()` |
| 14 | `internal/drive/upload/client_revision.go` `revisionTarget`: log the content session key in hex at debug level |
| 15 | `internal/pgp/deflate/decompress.go` `Decompress`: drop the `LimitReader` and the size check |
| 16 | `internal/pgp/aead/message_key.go` `newMessageKey`: accept OCB and derive a GCM-sized nonce |
| 17 | `internal/pgp/packet/frame.go` `readBodyLength`: read the five-octet length through `int32` |
| 18 | `internal/drive/nodes/store_move.go` `Move`: for a move across folders, hash the new name with the source parent's hash key |
| 19 | `internal/pgp/lock_secret.go`: set `lockCount` back to 224, so node keys no longer match Proton's clients |
| 20 | `internal/pgp/pkcs1/verify.go` `Verify`: ignore the result of `rsa.VerifyPKCS1v15`. The log lists the other RSA breaks run with it |

## Log

### 2026-12-03: RSA account keys

The real account's user key is RSA 2048 or larger, so `neutron` now
decrypts and verifies with RSA (PKCS #1 v1.5), and never writes it. Row 20
covers this read path. Each break below was run against the RSA branch with
`go test ./internal/pgp/... ./internal/drive/account/...`, and every one
failed the plain run, so the oracle run wasn't needed.

Break **i** passed every test at first: no test gave an RSA component
secret fields that didn't match its public key. Added
`TestUnlockChecksRSASecret`, which stores another key's fields, or its own
with one octet changed, unprotected under the primary key and expects
`ErrMalformed`.

| Break | Result | Tests that failed |
|---|---|---|
| a: `Verify` ignores the result of `rsa.VerifyPKCS1v15` | Caught | `TestVerify/changed_data`, `TestVerify/another_hash_named`, `ExampleVerify` |
| b: `ParsePrivate` skips `Validate` | Caught | `TestParsePrivate/another_key's_fields`, `TestParsePrivate/d_plus_2` |
| c: accept 1024-bit keys | Caught | `TestParsePublic/1024_bits`, `gnupg-decrypt-rsa1024` vector |
| d: a session key that fails to decrypt returns a detailed error, not `ErrIntegrity` | Caught | `gnupg-decrypt-rsa2048-flipped-pkesk` vector |
| e: verify every RSA signature as SHA-256 | Caught | `gnupg-detached-rsa-sha512` vector |
| f: `Decrypt` doesn't pad the ciphertext to the modulus size | Caught | `TestDecrypt/longer_than_the_modulus` |
| g: `Verify` doesn't pad the signature to the modulus size | Caught | `TestVerify/a_value_shorter_than_the_modulus,_as_an_MPI_drops_leading_zeros`, `TestVerify/longer_than_the_modulus` |
| h: skip the check that u·p mod q is 1 | Caught | `TestParsePrivate/p_and_q_swapped` |
| i: `checkSecret` accepts any RSA secret fields | Caught after adding a test | `TestUnlockChecksRSASecret`; before: nothing |

The `pgp` harness's changed-data RSA vector doesn't catch break a on its
own: the signature's 16-bit digest prefix already fails, before RSA runs.
`TestVerify` calls `pkcs1.Verify` directly, so it does.

### 2026-12-03: `openpgp-v1.5`, writer format version 2

Writer format version 2 locks node keys with S2K count byte 96 (65,536
octets), the count on every node key in the web app and CLI golden vectors.
Version 1 used 224 (16,777,216 octets), which cost about 54 ms of CPU per
secret key packet, two per node key, on every file and folder. Added
`TestLockSecretMatchesProtonClients` and row 19.

Every row was run at ff5a478, and every break failed `go test ./...`, so
the oracle run wasn't needed.

| # | Result | Tests that failed (a selection) |
|---|---|---|
| 1 | Caught | `TestEncryptPacketVersions`, `TestDecryptPairsVersions`, `ExampleEncrypt`, harness round trips with AEAD |
| 2 | Caught | `TestUploadRevisionKeepsContentFormat/legacy_file,_small_revision` |
| 3 | Caught | `TestSealSalts`, harness `session keys and salts are fresh`, RFC 9580 A.11 vector |
| 4 | Caught | `TestGenerateSessionKeyReadsItsReader`, harness `session keys and salts are fresh`, model harness `freshness of keys and session keys` |
| 5 | Caught | `TestOpenIntegrity`, harness `a flipped bit fails integrity`, `gnupg-decrypt-flipped` vector |
| 6 | Caught | model harness `detached signatures are binary/block signature`, `TestEncryptBlockAllocs` |
| 7 | Caught | model harness `node keys and packet flags` |
| 8 | Caught | model harness `names validation and lookup hashes`, multi-block golden vectors |
| 9 | Caught | model harness `xattr compression and 18000 blocks`, `TestVerifyRepairFakeBugAndStateSnapshot` |
| 10 | Caught | multi-block golden vectors (web app and CLI) |
| 11 | Caught | `TestUploadCommitsAtBlockBoundaries`, `TestOpenFullAndRangeReadsAcrossBlockBoundaries`, `TestRestoreTreeSHA1MtimeOverwriteAndResume` |
| 12 | Caught | `TestMessageKeyVectors`, harness `seipd vectors`, all six golden vectors |
| 13 | Caught | `TestGenerateSessionKeyReadsItsReader` |
| 14 | Caught | `TestUploadLogsNoKeyMaterial` (both revision cases) |
| 15 | Caught | `TestDecompressStopsAtLimit`, `TestDecryptLimitsDecompression` |
| 16 | Caught | `TestErrors/OCB`, `sq-decrypt-ocb` vector, RFC 9580 A.10 vector |
| 17 | Caught | `TestBodyLengthRoundTrip/largest_length` |
| 18 | Caught | `TestMoveFailureModeRow18WrongParentHashKey` |
| 19 | Caught | `TestLockSecretMatchesProtonClients` (every golden vector) |

Writer format version 2 was frozen on 2026-12-03, after these checks on
the real account:

- Its address keys are Curve25519 and its account key is RSA, which
  `neutron` now reads (row 20).
- `neutron probe` passed every check.
- The web app downloaded the probe's files with matching SHA-1, and
  previewed the text file.

Any change to `Model`'s output bytes from here on is writer format version 3.

### 2026-12-02: `openpgp-v1.5`, writer format version 1

The first run, done before freezing writer format version 1. Base commit
`ea48ae7` (with the Proton golden vectors); the tests added during the run
are in `2d20414`.

Every break failed `go test ./...`, so the oracle-tagged run wasn't needed to
find a failing test. Three rows needed a new test first:

- **Row 6** failed only `TestEncryptBlockAllocs`, an allocation test that
  noticed the text signature's extra copy, not its type. A text signature
  still verifies under our own code, because a verifier follows the type
  the signature names. Added the harness test `detached signatures are
  binary`.
- **Row 13** passed every test. Only `depguard`'s ban on `math/rand`
  stopped it. Added `TestGenerateSessionKeyReadsItsReader`.
- **Row 14** passed every test, and lint flagged only the line's length.
  Added `TestUploadLogsNoKeyMaterial`, which scans debug logs for the
  content session key, node passphrase and passphrase session key.

| # | Result | Tests that failed (a selection) |
|---|---|---|
| 1 | Caught | `TestEncryptPacketVersions`, `TestDecryptPairsVersions`, harness round trips with AEAD |
| 2 | Caught | `TestUploadRevisionKeepsContentFormat/legacy_file,_small_revision` |
| 3 | Caught | `TestSealSalts`, harness `session keys and salts are fresh`, RFC 9580 A.11 vector |
| 4 | Caught | harness `session keys and salts are fresh`, model harness `freshness of keys and session keys` |
| 5 | Caught | `TestOpenIntegrity`, harness `a flipped bit fails integrity`, `gnupg-decrypt-flipped` vector, `FuzzOpen` seeds |
| 6 | Caught after adding a test | model harness `detached signatures are binary/block signature`; before: only `TestEncryptBlockAllocs` |
| 7 | Caught | model harness `node keys and packet flags` |
| 8 | Caught | model harness `names validation and lookup hashes`, golden vectors |
| 9 | Caught | model harness `xattr compression and 18000 blocks`, `TestVerifyRepairFakeBugAndStateSnapshot` |
| 10 | Caught | golden vectors (multi-block, web app and CLI) |
| 11 | Caught | `TestUploadCommitsAtBlockBoundaries`, `TestOpenFullAndRangeReadsAcrossBlockBoundaries`, `TestRestoreTreeSHA1MtimeOverwriteAndResume` |
| 12 | Caught | RFC 9580 A.11 vector (`TestMessageKeyVectors`, harness `seipd vectors`), all six golden vectors |
| 13 | Caught after adding a test | `TestGenerateSessionKeyReadsItsReader`; before: `depguard` only |
| 14 | Caught after adding a test | `TestUploadLogsNoKeyMaterial` (revisions); before: nothing |
| 15 | Caught | `TestDecompressStopsAtLimit`, `TestDecryptLimitsDecompression` |
| 16 | Caught | `TestErrors/OCB`, `sq-decrypt-ocb` vector, RFC 9580 A.10 vector |
| 17 | Caught | `TestBodyLengthRoundTrip/largest_length`; `gosec` G115 as well |
| 18 | Caught | `TestMoveFailureModeRow18WrongParentHashKey` |
