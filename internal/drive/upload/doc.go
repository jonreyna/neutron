// Package upload uploads local files to Proton Drive, either as new files or
// as new revisions of existing files.
//
// It follows ProtonDriveApps/sdk client/js/src/internal/upload at the pinned
// tag recorded in docs/parity.md. Every upload runs the same sequence:
//
//  1. Create a draft: a new file link with its first revision, or a new
//     revision on an existing file.
//  2. Fetch the draft revision's 32-byte block verification challenge.
//  3. Encrypt and sign the file in [BlockSize] blocks, indexed from 1, with a
//     trial decrypt of each block.
//  4. Request storage URLs for the blocks in batches, each block carrying its
//     SHA-256 hash, encrypted signature, and verifier token.
//  5. POST each encrypted block to storage.
//  6. Commit the revision with a signed manifest of the block digests and a
//     compressed, encrypted XAttr holding the size, block sizes, SHA-1, and
//     modification time.
//
// [Client] is the entry point. Files of [BlockSize] bytes or less go through
// [Client.Prepare], which reads the file once into an exact-size buffer and
// encrypts it before any network request, and then [Prepared.Send]. This lets
// a caller read and encrypt the next files while earlier ones are on the
// network. [Client.Upload] picks that path for small files and streams larger
// ones: up to [Config.EncryptAhead] blocks are encrypted ahead of the network,
// storage URLs are requested [Config.BatchSize] blocks at a time, and up to
// [Config.InFlight] blocks of one file are sent at once.
// [Client.UploadRevision] uploads a new revision of an existing file the same
// way.
//
// Safety rules:
//
//   - A name conflict (Proton Code 2500) never overwrites anything. When the
//     conflicting link is a leftover draft (no active revision) whose
//     ClientUID matches [Config.ClientUID], the draft is deleted and the
//     create is retried once. Any other conflict returns the wrapped
//     [*api.ConflictError] for the caller to decide.
//   - A failed or canceled upload deletes its draft (the new link, or the new
//     revision) on a short context that survives cancellation, so no ghost
//     drafts remain.
//   - Block bodies are byte slices, so the API client's retries after a
//     dropped connection or a 5xx response replay them.
//   - A file whose size or modification time changes while it is being read
//     fails with [ErrFileChanged] after rollback; the caller retries later.
//   - A new revision reuses the file's existing content session key, so a file
//     written with AEAD content stays AEAD and a legacy file stays legacy.
//
// Every [Result] carries the writer identity (tool version, crypto model ID,
// and writer format version) that produced it, for the sync tool's manifest.
package upload
