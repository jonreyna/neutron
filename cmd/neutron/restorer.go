package main

import (
	"cmp"
	"context"
	"crypto/sha1" //nolint:gosec // G505: Proton Drive XAttr uses SHA-1 content digests
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jonreyna/neutron/internal/drive/download"
	"github.com/jonreyna/neutron/internal/drive/nodes"
)

// restorer recursively downloads a remote Proton Drive folder or file into a
// local directory, verifying SHA-1 digests and restoring XAttr mtimes.
type restorer struct {
	// nodes resolves paths and lists folder children.
	nodes *nodes.Store
	// downloader reads decrypted attributes and streams verified blocks.
	downloader *download.Client
	// overwrite allows replacing differing existing local files.
	overwrite bool
	// summary records counts for the final past-tense output line.
	summary restoreSummary
}

const (
	// restoreDirPerm is the permission mode for restored directories.
	restoreDirPerm = 0o750
	// restoreFilePerm is the permission mode for restored files.
	restoreFilePerm = 0o600
	// restoreTmpSuffix marks in-progress temporary files so canceled runs
	// never leave partial files at their final path.
	restoreTmpSuffix = ".neutron-restore.tmp"
)

// errRestoreFileExists reports an existing local file that differs from the
// remote copy when --overwrite was not passed.
var errRestoreFileExists = errors.New("restore target already exists")

// errRestoreSHA1Mismatch reports a downloaded file whose plaintext SHA-1
// disagreed with its XAttr digest.
var errRestoreSHA1Mismatch = errors.New("restore sha1 mismatch")

// errUnsafeRemoteName reports a remote Drive name that cannot be safely
// joined into a local path.
var errUnsafeRemoteName = errors.New("unsafe remote name")

// restoreNode restores node (either a file or folder tree) into destDir.
func (r *restorer) restoreNode(ctx context.Context, node *nodes.Node, destDir string) error {

	if err := ctx.Err(); err != nil {
		return fmt.Errorf("restore canceled: %w", err)
	}

	if node.IsFolder() {
		return r.restoreDir(ctx, node, destDir)
	}

	if err := validateSafeName(node.Name); err != nil {
		return err
	}

	if err := os.MkdirAll(destDir, restoreDirPerm); err != nil {
		return fmt.Errorf("create restore directory %s: %w", destDir, err)
	}

	return r.restoreFile(ctx, node, filepath.Join(destDir, node.Name))
}

// restoreDir creates dirPath, restores every child in deterministic order,
// and applies the folder's XAttr mtime after child creation completes.
func (r *restorer) restoreDir(ctx context.Context, folder *nodes.Node, dirPath string) error {

	if err := os.MkdirAll(dirPath, restoreDirPerm); err != nil {
		return fmt.Errorf("create directory %s: %w", dirPath, err)
	}

	r.summary.dirsCreated++

	children, err := r.listSortedChildren(ctx, folder.ID)
	if err != nil {
		return err
	}

	for i := range children {
		if err := r.restoreChild(ctx, &children[i], dirPath); err != nil {
			return err
		}
	}

	r.applyFolderModTime(ctx, folder.ID, dirPath)

	return nil
}

// restoreChild validates child's name and restores it inside dirPath.
func (r *restorer) restoreChild(ctx context.Context, child *nodes.Node, dirPath string) error {

	if err := validateSafeName(child.Name); err != nil {
		return err
	}

	target := filepath.Join(dirPath, child.Name)
	if child.IsFolder() {
		return r.restoreDir(ctx, child, target)
	}

	return r.restoreFile(ctx, child, target)
}

// listSortedChildren drains folderID's children and sorts them by name.
func (r *restorer) listSortedChildren(ctx context.Context, folderID string) ([]nodes.Node, error) {

	var children []nodes.Node
	for child, err := range r.nodes.Children(ctx, folderID) {
		if err != nil {
			return nil, fmt.Errorf("list remote folder %s: %w", folderID, err)
		}

		children = append(children, child)
	}

	slices.SortFunc(children, func(a, b nodes.Node) int {
		return cmp.Compare(a.Name, b.Name)
	})

	return children, nil
}

// applyFolderModTime sets dirPath's mtime from folderID's XAttr best-effort.
func (r *restorer) applyFolderModTime(ctx context.Context, folderID, dirPath string) {

	attrs, err := r.downloader.Attributes(ctx, folderID)
	if err != nil || attrs.ModTime.IsZero() {
		return
	}

	chtimesBestEffort(dirPath, attrs.ModTime)
}

// restoreFile downloads fileNode to destPath, skipping already-complete
// files on resume and refusing to overwrite differing files unless overwrite
// is enabled.
func (r *restorer) restoreFile(ctx context.Context, fileNode *nodes.Node, destPath string) error {

	attrs, err := r.downloader.Attributes(ctx, fileNode.ID)
	if err != nil {
		return fmt.Errorf("read attributes for %s: %w", fileNode.Name, err)
	}

	complete, err := r.checkExistingTarget(destPath, &attrs)
	if err != nil {
		return err
	}

	if complete {
		if !attrs.ModTime.IsZero() {
			chtimesBestEffort(destPath, attrs.ModTime)
		}

		r.summary.filesSkipped++

		return nil
	}

	written, err := r.downloadToFile(ctx, fileNode.ID, destPath, &attrs)
	if err != nil {
		return err
	}

	r.summary.filesRestored++
	r.summary.bytesRestored += written

	return nil
}

// checkExistingTarget reports whether destPath already matches attrs's
// size and SHA-1. If destPath exists and differs without overwrite, it
// returns errRestoreFileExists.
func (r *restorer) checkExistingTarget(destPath string, attrs *download.Attributes) (bool, error) {

	info, err := os.Lstat(destPath)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}

	if err != nil {
		return false, fmt.Errorf("stat %s: %w", destPath, err)
	}

	if info.Mode().IsRegular() && localMatchesAttributes(destPath, info.Size(), attrs) {
		return true, nil
	}

	if !r.overwrite {
		return false, fmt.Errorf("%w: %s (pass --overwrite to replace)", errRestoreFileExists, destPath)
	}

	return false, nil
}

// downloadToFile streams fileID into a temporary file alongside destPath,
// checks SHA-1 against attrs.SHA1, sets mtime, and atomically renames it.
func (r *restorer) downloadToFile(
	ctx context.Context,
	fileID string,
	destPath string,
	attrs *download.Attributes,
) (int64, error) {

	reader, err := r.downloader.Open(ctx, fileID, 0, -1)
	if err != nil {
		return 0, fmt.Errorf("open remote file %s: %w", fileID, err)
	}

	tmpPath := destPath + restoreTmpSuffix
	written, gotSHA1, copyErr := streamToTempFile(tmpPath, destPath, reader)
	closeErr := reader.Close()
	if copyErr != nil {
		removeBestEffort(tmpPath)
		return 0, errors.Join(copyErr, closeErr)
	}

	if closeErr != nil {
		removeBestEffort(tmpPath)
		return 0, fmt.Errorf("close remote reader: %w", closeErr)
	}

	if attrs.SHA1 != "" && gotSHA1 != attrs.SHA1 {
		removeBestEffort(tmpPath)
		return 0, fmt.Errorf(
			"%w for %s: got %s, want %s",
			errRestoreSHA1Mismatch,
			destPath,
			gotSHA1,
			attrs.SHA1,
		)
	}

	if err := finalizeTempFile(tmpPath, destPath, attrs.ModTime); err != nil {
		removeBestEffort(tmpPath)
		return 0, err
	}

	return written, nil
}

// streamToTempFile copies src into tmpPath while computing its lowercase hex
// SHA-1 digest.
func streamToTempFile(tmpPath, destPath string, src io.Reader) (int64, string, error) {

	//nolint:gosec // G304: tmpPath is validated under the user's --to directory
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, restoreFilePerm)
	if err != nil {
		return 0, "", fmt.Errorf("create temp restore file %s: %w", tmpPath, err)
	}

	//nolint:gosec // G401: Proton Drive XAttr uses SHA-1 content digests
	h := sha1.New()
	written, copyErr := io.Copy(io.MultiWriter(f, h), src)
	if copyErr != nil {
		return 0, "", errors.Join(fmt.Errorf("download %s: %w", destPath, copyErr), f.Close())
	}

	if syncErr := f.Sync(); syncErr != nil {
		return 0, "", errors.Join(fmt.Errorf("sync %s: %w", tmpPath, syncErr), f.Close())
	}

	if closeErr := f.Close(); closeErr != nil {
		return 0, "", fmt.Errorf("close %s: %w", tmpPath, closeErr)
	}

	return written, hex.EncodeToString(h.Sum(nil)), nil
}

// finalizeTempFile sets modTime on tmpPath and atomically renames it to
// destPath.
func finalizeTempFile(tmpPath, destPath string, modTime time.Time) error {

	if !modTime.IsZero() {
		if err := os.Chtimes(tmpPath, modTime, modTime); err != nil {
			return fmt.Errorf("set mtime on %s: %w", destPath, err)
		}
	}

	if err := os.Rename(tmpPath, destPath); err != nil {
		return fmt.Errorf("rename %s to %s: %w", tmpPath, destPath, err)
	}

	return nil
}

// chtimesBestEffort updates p's mtime, ignoring non-fatal OS errors.
func chtimesBestEffort(p string, modTime time.Time) {
	//nolint:errcheck,gosec // G104: best-effort timestamp restoration
	os.Chtimes(p, modTime, modTime)
}

// removeBestEffort removes a temporary restore file on error cleanup.
func removeBestEffort(p string) {
	//nolint:errcheck,gosec // G104: best-effort temp file cleanup
	os.Remove(p)
}

// localMatchesAttributes reports whether the local regular file at p matches
// attrs's expected size and SHA-1 digest.
func localMatchesAttributes(p string, localSize int64, attrs *download.Attributes) bool {

	if attrs.SHA1 == "" {
		return false
	}

	if attrs.HasSize && localSize != attrs.Size {
		return false
	}

	got, err := fileSHA1Hex(p)
	if err != nil {
		return false
	}

	return got == attrs.SHA1
}

// fileSHA1Hex computes the lowercase hex SHA-1 digest of the local file at p.
func fileSHA1Hex(p string) (string, error) {

	//nolint:gosec // G304: p is a validated restore destination file
	f, err := os.Open(p)
	if err != nil {
		return "", fmt.Errorf("open %s for sha1: %w", p, err)
	}

	//nolint:gosec // G401: Proton Drive XAttr uses SHA-1 content digests
	h := sha1.New()
	_, copyErr := io.Copy(h, f)
	closeErr := f.Close()
	if copyErr != nil {
		return "", fmt.Errorf("hash %s: %w", p, copyErr)
	}

	if closeErr != nil {
		return "", fmt.Errorf("close %s: %w", p, closeErr)
	}

	return hex.EncodeToString(h.Sum(nil)), nil
}

// validateSafeName rejects remote Drive names that could escape destDir.
func validateSafeName(name string) error {

	if name == "" || name == "." || name == parentDirSegment || strings.ContainsAny(name, "/\\") {
		return fmt.Errorf("%w: %q", errUnsafeRemoteName, name)
	}

	return nil
}
