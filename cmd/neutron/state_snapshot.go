package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/download"
	"github.com/jonreyna/neutron/internal/drive/nodes"
	"github.com/jonreyna/neutron/internal/drive/upload"
	"github.com/jonreyna/neutron/internal/profile"
	"github.com/jonreyna/neutron/internal/store"
)

const (
	// stateSnapshotDirName is the reserved Drive folder holding profile
	// state snapshots (always excluded from sync).
	stateSnapshotDirName = ".neutron-state"
	// stateSnapshotFileName is the compressed tar archive uploaded for each
	// profile's manifest store.
	stateSnapshotFileName = "state.tar.gz"
	// stateDirPerm is the owner-only directory mode for profile state dirs.
	stateDirPerm = 0o700
	// maxSnapshotEntryBytes caps a single extracted state file size (512 MiB).
	maxSnapshotEntryBytes int64 = 512 << 20
	// snapshotFileTable is the allowlisted manifest table filename.
	snapshotFileTable = "table"
	// snapshotFileJournal is the allowlisted manifest journal filename.
	snapshotFileJournal = "journal"
	// snapshotFileMeta is the allowlisted manifest metadata filename.
	snapshotFileMeta = "meta.json"
	// snapshotFileWriters is the allowlisted manifest writers filename.
	snapshotFileWriters = "writers.json"
	// snapshotFileDirty is the allowlisted manifest dirty-set filename.
	snapshotFileDirty = "dirty"
)

// errDisallowedSnapshotFile reports an archive entry outside the fixed
// allowlist of manifest store files (for example session.json or path
// traversal).
var errDisallowedSnapshotFile = errors.New("disallowed snapshot file")

// stateSnapshotFiles returns the fixed allowlist of manifest store filenames
// included in remote state snapshots. session.json, client-uid, and lock are
// intentionally excluded.
func stateSnapshotFiles() []string {
	return []string{
		snapshotFileTable,
		snapshotFileJournal,
		snapshotFileMeta,
		snapshotFileWriters,
		snapshotFileDirty,
	}
}

// allowedSnapshotFilename returns the canonical allowlisted filename
// matching name, breaking taint flow from untrusted tar archive headers.
func allowedSnapshotFilename(name string) (string, bool) {

	switch name {
	case snapshotFileTable:
		return snapshotFileTable, true
	case snapshotFileJournal:
		return snapshotFileJournal, true
	case snapshotFileMeta:
		return snapshotFileMeta, true
	case snapshotFileWriters:
		return snapshotFileWriters, true
	case snapshotFileDirty:
		return snapshotFileDirty, true
	default:
		return "", false
	}
}

// stateSnapshotRemoteDir returns the Drive folder path holding profName's
// state snapshot.
func stateSnapshotRemoteDir(profName string) string {
	return path.Join("/my-files", stateSnapshotDirName, profName)
}

// uploadStateSnapshot archives prof's manifest store (never session.json)
// into a compressed tar.gz and uploads or revises it under
// /my-files/.neutron-state/<profile>/state.tar.gz.
func uploadStateSnapshot(
	ctx context.Context,
	prof profile.Profile,
	nodesStore *nodes.Store,
	uploader *upload.Client,
) error {

	tmpPath, err := writeStateArchive(prof.StateDir)
	if err != nil {
		return err
	}
	defer removeBestEffort(tmpPath)

	remoteDir, err := nodesStore.Resolve(ctx, stateSnapshotRemoteDir(prof.Name), nodes.ResolveCreate)
	if err != nil {
		return fmt.Errorf("resolve state snapshot folder: %w", err)
	}

	return uploadOrReviseSnapshot(ctx, uploader, remoteDir.ID, tmpPath)
}

// uploadOrReviseSnapshot uploads tmpPath as state.tar.gz under parentID,
// revising the existing file when a 2500 name conflict occurs.
func uploadOrReviseSnapshot(
	ctx context.Context,
	uploader *upload.Client,
	parentID string,
	tmpPath string,
) error {

	opts := &upload.Options{ModificationTime: time.Now().UTC()}

	f, err := os.Open(tmpPath) //nolint:gosec // G304: tmpPath is created by os.CreateTemp
	if err != nil {
		return fmt.Errorf("open state snapshot archive: %w", err)
	}

	_, upErr := uploader.Upload(ctx, parentID, stateSnapshotFileName, f, opts)
	closeErr := f.Close()
	if upErr == nil {
		if closeErr != nil {
			return fmt.Errorf("close state snapshot archive: %w", closeErr)
		}

		return nil
	}

	conflict, isConflict := errors.AsType[*api.ConflictError](upErr)
	if !isConflict || conflict.ExistingID == "" {
		return fmt.Errorf("upload state snapshot: %w", upErr)
	}

	rf, err := os.Open(tmpPath) //nolint:gosec // G304: tmpPath is created by os.CreateTemp
	if err != nil {
		return fmt.Errorf("reopen state snapshot archive: %w", err)
	}

	_, revErr := uploader.UploadRevision(ctx, conflict.ExistingID, rf, opts)
	revCloseErr := rf.Close()
	if revErr != nil {
		return fmt.Errorf("upload state snapshot revision: %w", revErr)
	}

	if revCloseErr != nil {
		return fmt.Errorf("close state snapshot archive: %w", revCloseErr)
	}

	return nil
}

// writeStateArchive packs all present allowlisted manifest files from
// stateDir into a temporary gzipped tar file and returns its path.
func writeStateArchive(stateDir string) (string, error) {

	tmp, err := os.CreateTemp("", "neutron-state-*.tar.gz")
	if err != nil {
		return "", fmt.Errorf("create temp state snapshot: %w", err)
	}

	tmpPath := tmp.Name()
	if err := packStateTarGz(tmp, stateDir); err != nil {
		closeErr := tmp.Close()
		removeBestEffort(tmpPath)

		return "", errors.Join(err, closeErr)
	}

	if err := tmp.Close(); err != nil {
		removeBestEffort(tmpPath)
		return "", fmt.Errorf("close temp state snapshot: %w", err)
	}

	return tmpPath, nil
}

// packStateTarGz writes allowlisted manifest files from stateDir into w as
// a gzipped tar stream.
func packStateTarGz(w io.Writer, stateDir string) error {

	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)

	for _, name := range stateSnapshotFiles() {
		if err := addStateFileToTar(tw, stateDir, name); err != nil {
			return errors.Join(err, tw.Close(), gz.Close())
		}
	}

	if err := tw.Close(); err != nil {
		return errors.Join(fmt.Errorf("close snapshot tar writer: %w", err), gz.Close())
	}

	if err := gz.Close(); err != nil {
		return fmt.Errorf("close snapshot gzip writer: %w", err)
	}

	return nil
}

// addStateFileToTar appends stateDir/name to tw if the file exists.
func addStateFileToTar(tw *tar.Writer, stateDir, name string) error {

	full := filepath.Join(stateDir, name)
	//nolint:gosec // G304: name comes from the fixed stateSnapshotFiles allowlist
	data, err := os.ReadFile(full)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("read state file %s: %w", name, err)
	}

	hdr := &tar.Header{
		Name:    name,
		Mode:    restoreFilePerm,
		Size:    int64(len(data)),
		ModTime: time.Now().UTC(),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("write snapshot header %s: %w", name, err)
	}

	if _, err := tw.Write(data); err != nil {
		return fmt.Errorf("write snapshot entry %s: %w", name, err)
	}

	return nil
}

// restoreStateSnapshot downloads the profile's remote state.tar.gz archive,
// extracts allowlisted manifest files atomically into prof.StateDir, and runs
// store.Check on the restored store.
func restoreStateSnapshot(
	ctx context.Context,
	prof profile.Profile,
	nodesStore *nodes.Store,
	downloader *download.Client,
) error {

	remotePath := path.Join(stateSnapshotRemoteDir(prof.Name), stateSnapshotFileName)
	snapNode, err := nodesStore.Resolve(ctx, remotePath, nodes.ResolveExisting)
	if err != nil {
		return fmt.Errorf("resolve remote state snapshot %q: %w", remotePath, err)
	}

	reader, err := downloader.Open(ctx, snapNode.ID, 0, -1)
	if err != nil {
		return fmt.Errorf("open remote state snapshot: %w", err)
	}

	if err := os.MkdirAll(prof.StateDir, stateDirPerm); err != nil {
		return errors.Join(fmt.Errorf("create state directory: %w", err), reader.Close())
	}

	extractErr := extractStateTarGz(reader, prof.StateDir)
	closeErr := reader.Close()
	if extractErr != nil {
		return errors.Join(extractErr, closeErr)
	}

	if closeErr != nil {
		return fmt.Errorf("close snapshot reader: %w", closeErr)
	}

	return verifyRestoredStore(prof.StateDir)
}

// extractStateTarGz unpacks allowlisted manifest files from a gzipped tar
// stream into stateDir atomically.
func extractStateTarGz(r io.Reader, stateDir string) error {

	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("open snapshot gzip stream: %w", err)
	}

	tw := tar.NewReader(gz)
	for {
		hdr, nextErr := tw.Next()
		if errors.Is(nextErr, io.EOF) {
			break
		}

		if nextErr != nil {
			return errors.Join(fmt.Errorf("read snapshot tar entry: %w", nextErr), gz.Close())
		}

		if err := extractOneStateFile(tw, hdr, stateDir); err != nil {
			return errors.Join(err, gz.Close())
		}
	}

	if err := gz.Close(); err != nil {
		return fmt.Errorf("close snapshot gzip reader: %w", err)
	}

	return nil
}

// extractOneStateFile validates hdr.Name against the allowlist and writes
// the file atomically into stateDir using the canonical allowlisted name.
func extractOneStateFile(r io.Reader, hdr *tar.Header, stateDir string) error {

	safeName, allowed := allowedSnapshotFilename(hdr.Name)
	if !allowed {
		return fmt.Errorf("%w: %q", errDisallowedSnapshotFile, hdr.Name)
	}

	if hdr.Size < 0 || hdr.Size > maxSnapshotEntryBytes {
		return fmt.Errorf("%w: %q size %d out of bounds", errDisallowedSnapshotFile, safeName, hdr.Size)
	}

	limited := io.LimitReader(r, hdr.Size)
	data, err := io.ReadAll(limited)
	if err != nil {
		return fmt.Errorf("read snapshot entry %s: %w", safeName, err)
	}

	destPath := filepath.Join(stateDir, safeName)
	tmpPath := destPath + restoreTmpSuffix
	if err := os.WriteFile(tmpPath, data, restoreFilePerm); err != nil {
		return fmt.Errorf("write restored state file %s: %w", safeName, err)
	}

	if err := os.Rename(tmpPath, destPath); err != nil {
		removeBestEffort(tmpPath)
		return fmt.Errorf("rename restored state file %s: %w", safeName, err)
	}

	return nil
}

// verifyRestoredStore opens the restored manifest store and runs Check().
func verifyRestoredStore(stateDir string) error {

	st, err := store.Open(stateDir)
	if err != nil {
		return fmt.Errorf("open restored manifest store: %w", err)
	}

	checkErr := st.Check()
	closeErr := st.Close()
	if checkErr != nil {
		return errors.Join(fmt.Errorf("check restored manifest store: %w", checkErr), closeErr)
	}

	if closeErr != nil {
		return fmt.Errorf("close restored manifest store: %w", closeErr)
	}

	return nil
}
