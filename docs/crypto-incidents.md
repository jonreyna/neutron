# Crypto incident response procedure

This document records the procedure followed whenever a cryptographic bug is
found in a shipped `neutron` writer format, along with the permanent log of
incidents.

## Procedure

1. **Reproduce it as a failing vector** in `testdata/vectors/regressions/crypto-NNNN/`,
   using a captured or minimal text-only input and the expected output. Commit
   the failing vector first.
2. **Classify the impact:**
   - Can Proton's apps read the affected files?
   - Can `neutron` read them?
   - Is confidentiality or integrity weakened?
   - Which model and writer format versions are affected?
3. **Fix the writer** and bump `cryptomodel.WriterFormatVersion`.
4. **Keep the reader bug-compatible.** If old output cannot be read by the
   fixed reader, add a reader quirk keyed to the affected writer range so
   restores and repairs continue to work for every previously uploaded file.
5. **Register the quirk** in `internal/drive/cryptomodel/quirks.go` with its
   bug ID, affected model and format range, impact classification, reader quirk
   name, and repair mode (`revision` or `replace`).
6. **Run the mutation check** (`docs/crypto-testing.md`) on the changed crypto
   code and verify `go test ./...` and `go test -tags oracle ./...` catch every
   deliberate break.
7. **Repair affected files:**
   - Run `neutron repair --bug crypto-NNNN --dry-run` first and inspect the
     affected count.
   - Run `neutron repair --bug crypto-NNNN` to rewrite each affected record:
     - Plaintext comes from the local file if its SHA-1 still matches the
       store record, otherwise from a Drive download through the reader quirk
       verified against the stored SHA-1. Records with neither are reported as
       unrecoverable.
     - `revision` mode uploads a new revision under the current writer when the
       node key and content session key are sound.
     - `replace` mode trashes the old node (leaving it recoverable in Proton
       trash) and uploads a fresh node under the same name for node-level bugs.
   - For security-weakening bugs, purge old revisions or trashed copies after
     verification so weak ciphertext does not linger.
8. **Verify** with `neutron verify --writer <new-id>` and `TestSpotCheck`
   against Proton's official CLI.
9. **Record the incident** in the log below with its bug ID, root cause,
   affected writer range, affected count, repair outcome, and date.

## Incident log

| Bug ID | Date | Affected writer | Impact | Repair mode | Outcome |
|---|---|---|---|---|---|
| *(none)* | | | | | Writer format versions 1 and 2 have no recorded incidents. |
