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

## Sources

| Folder | Source | License and attribution |
|---|---|---|
| `rfc/` | RFC 9580 Appendix A, the armored samples and the packet hex dumps in A.1, A.2, A.8.1, A.8.3, A.9 to A.11. Expected values come from the RFC's text and hex annotations, not from this code | Copyright (c) 2024 IETF Trust and the persons identified as the document authors (P. Wouters, D. Huigens, J. Winter, Y. Niibe). Code components are under the Revised BSD License, per the IETF Trust Legal Provisions |
| `gnupg/` | Generated with GnuPG 2.4.9 (`gpg --enarmor`), an implementation independent of this one, to pin the CRC24 armor checksum | Generated data; no license applies |
