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
| `internal/drive/nodes` | `client/js/src/internal/nodes` | Implemented (D4: volume/root, bounded LRU + SingleFlight, resolve, children, createFolder; D8 move planned) |
| `internal/drive/upload` | `client/js/src/internal/upload` | Implemented (D5: prepare/send for files up to one block, streaming with batched storage URLs, revisions that keep the file's content format, leftover-draft cleanup, rollback) |
| `internal/drive/download` | `client/js/src/internal/download` | Planned (D7) |
| `internal/drive/events` | `client/js/src/internal/events` | Planned (D7) |

## Open items to confirm against the SDK

- `IntendedUploadSize`: neutron rounds the size up to whole 4 MiB blocks.
  Confirm the SDK's coarsening rule before the D6 live probe.
- `ChecksumVerified`: neutron sends `false`, since it has no expected SHA-1
  to check the computed one against. Confirm what the SDK sends when it
  computes the digest in the same pass.
- Leftover drafts: neutron deletes a conflicting draft only when its
  `ClientUID` matches its own. Confirm the SDK applies the same check.

## Review checklist for new SDK tags

When a new `js/v*` tag is released on `ProtonDriveApps/sdk`:

1. Diff the mapped directories from the pinned tag to the new tag.
2. Check for route path changes, new error codes, verifier or `XAttr` rules,
   and crypto format updates.
3. Port relevant changes, update the pinned tag above, and record any writer
   format version bump in `internal/drive/cryptomodel`.
