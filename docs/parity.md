# Proton Drive SDK parity map

`neutron` tracks `ProtonDriveApps/sdk` so wire routes, error codes, crypto
formats, and event handling stay aligned with Proton's official clients.

- Upstream repository: `https://github.com/ProtonDriveApps/sdk`
- Pinned tag: `js/v0.25.0`
- Last reviewed: 2026-12-02

## Package mapping

| `neutron` package | `ProtonDriveApps/sdk` path | Status |
|---|---|---|
| `internal/drive/api` | `client/js/src/internal/apiService`, `client/js/src/internal/shares/apiService.ts`, `client/js/src/internal/nodes/apiService.ts`, `client/js/src/internal/upload/apiService.ts`, `client/js/src/internal/download/apiService.ts`, `client/js/src/internal/events/apiService.ts` | Implemented (D1) |
| `internal/drive/cryptomodel` | `client/js/src/crypto`, `client/js/src/internal/nodes/extendedAttributes.ts`, `client/js/src/internal/upload/cryptoService.ts` | Implemented (D3, model `openpgp-v1.5`, writer format 1) |
| `internal/drive/nodes` | `client/js/src/internal/nodes` | Implemented (D4/D7/D8: volume/root, bounded LRU + SingleFlight, resolve, children, createFolder, trash, move/rename) |
| `internal/drive/upload` | `client/js/src/internal/upload` | Implemented (D5: prepare/send for files up to one block, streaming with batched storage URLs, revisions that keep the file's content format, leftover-draft cleanup, rollback) |
| `internal/drive/download` | `client/js/src/internal/download` | Implemented (D7: Attributes with missing-ModificationTime fallback, Open with block-aligned range reads, per-block SHA-256 and SEIPD verification, manifest verification) |
| `internal/drive/events` | `client/js/src/internal/events` | Implemented (D7: LatestCursor, paginated Poll, cache invalidation, Refresh -> ErrCursorExpired) |

## Upload behavior checked against the SDK

Checked 2026-12-02 against `client/js/src/internal/upload` and
`client/js/src/telemetry.ts` at `js/v0.25.0`.

- `IntendedUploadSize`: matches. neutron coarsens the size the way the
  SDK's `reduceSizePrecision` does: 0 stays 0, under 4,096 bytes becomes
  4,095, under 100,000 becomes 100,000, and larger sizes round down to a
  multiple of 100,000. A new file's draft sends `null` unless the result is
  over 100,000 (`apiService.createDraft`); a revision's draft sends the
  result, or `null` for an empty file (`apiService.createDraftRevision`).
- `ChecksumVerified`: matches. The SDK sends `true` only when its caller
  passed an expected SHA-1 and the computed one equals it (a mismatch fails
  the upload), and `false` otherwise. neutron has no expected SHA-1, so it
  sends `false`.
- Leftover drafts: neutron is stricter on purpose. Like the SDK
  (`manager.handleConflictError`), it deletes a conflicting draft only when
  `ConflictDraftClientUID` equals its own non-empty `ClientUID`, and retries
  the create. The SDK checks only that `ConflictDraftRevisionID` is set, then
  deletes the whole link with `delete_multiple`, so a file with an active
  revision and a draft revision in progress could be deleted along with
  it. neutron also requires that the conflict has no active revision.
  Whether Proton reports a draft revision on an active file is checked live
  in D6.
- Draft revisions: the SDK's `createDraftRevision` doesn't handle a
  conflicting draft revision at all. neutron deletes only that draft revision
  (never the file) when its `ClientUID` matches, then retries once.

## Review checklist for new SDK tags

When a new `js/v*` tag is released on `ProtonDriveApps/sdk`:

1. Diff the mapped directories from the pinned tag to the new tag.
2. Check for route path changes, new error codes, verifier or `XAttr` rules,
   and crypto format updates.
3. Port relevant changes, update the pinned tag above, and record any writer
   format version bump in `internal/drive/cryptomodel`.
