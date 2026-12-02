package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/upload"
)

// probeRun is one run of neutron probe: what it uploads with, the Drive
// folder it writes into, and where it reports.
type probeRun struct {
	// out receives one past-tense line per step.
	out io.Writer
	// upload sends the probe's files.
	upload *upload.Client
	// transport records the traffic and stops requests on cue.
	transport *probeTransport
	// localDir holds the local copies of the files being uploaded.
	localDir string
	// folderID is the run folder's link ID.
	folderID string
	// folderPath is the run folder's Drive path, for the report.
	folderPath string
	// files holds the last result for each uploaded name, in upload order.
	files []upload.Result
}

const (
	// probeTinyName is the small file's name.
	probeTinyName = "tiny.txt"
	// probeLargeName is the 6 MiB file's name.
	probeLargeName = "six-mib.bin"
	// probeDraftName is the file the leftover-draft check uploads.
	probeDraftName = "draft.txt"
	// probeLargeSize is the large file's size: one full 4 MiB block and a
	// partial one.
	probeLargeSize = 6 << 20
	// localFilePerm is the mode of the local copies.
	localFilePerm = 0o600
	// noneSeen stands in for an empty value in the report.
	noneSeen = "(none)"
)

// errProbeFailed reports a probe check whose outcome was wrong.
var errProbeFailed = errors.New("probe failed")

// run uploads the probe's files and runs each check in order, stopping at
// the first failure.
func (r *probeRun) run(ctx context.Context, runName string) error {

	tiny := fmt.Appendf(nil, "neutron probe %s\n", runName)

	large := make([]byte, probeLargeSize)
	if _, err := rand.Read(large); err != nil {
		return fmt.Errorf("generate %s: %w", probeLargeName, err)
	}

	tinyFile, err := r.uploadNew(ctx, probeTinyName, tiny)
	if err != nil {
		return err
	}

	if _, err := r.uploadNew(ctx, probeLargeName, large); err != nil {
		return err
	}

	if err := r.checkNameConflict(ctx, &tinyFile, tiny); err != nil {
		return err
	}

	if err := r.checkLeftoverDraft(ctx, tiny); err != nil {
		return err
	}

	if err := r.checkDraftRevisionConflict(ctx, &tinyFile, tiny); err != nil {
		return err
	}

	if err := r.reportHeaders(); err != nil {
		return err
	}

	return r.reportFiles()
}

// checkNameConflict uploads the tiny file again under the same name and
// checks that Proton answers 2500 with the existing file's link ID.
func (r *probeRun) checkNameConflict(ctx context.Context, existing *upload.Result, data []byte) error {

	_, err := r.uploadNew(ctx, probeTinyName, data)
	if err == nil {
		return fmt.Errorf("%w: a second %s was uploaded instead of a 2500 conflict", errProbeFailed, probeTinyName)
	}

	ce, ok := errors.AsType[*api.ConflictError](err)
	if !ok || ce.APIError == nil || ce.APIError.Code != api.CodeAlreadyExists {
		return fmt.Errorf("%w: upload %s again: want a 2500 conflict: %w", errProbeFailed, probeTinyName, err)
	}

	if ce.ExistingID != existing.Node.ID {
		return fmt.Errorf("%w: upload %s again: ConflictLinkID %q, want %q",
			errProbeFailed, probeTinyName, ce.ExistingID, existing.Node.ID)
	}

	return r.printf("got 2500 for %s again, with ConflictLinkID %s (the existing file)\n", probeTinyName, ce.ExistingID)
}

// checkLeftoverDraft leaves a draft file behind by stopping every request
// after the create, then uploads the same name again and checks that the
// upload deleted its own leftover draft and committed.
func (r *probeRun) checkLeftoverDraft(ctx context.Context, data []byte) error {

	r.transport.armCut(isCreateFile)
	_, err := r.uploadNew(ctx, probeDraftName, data)
	cuts := r.transport.disarmCut()

	if err == nil || cuts == 0 {
		return fmt.Errorf("%w: leave a draft of %s: the upload didn't stop after the create: %w",
			errProbeFailed, probeDraftName, err)
	}

	err = r.printf("left a draft of %s by stopping %d requests after the create, rollback included\n",
		probeDraftName, cuts)
	if err != nil {
		return err
	}

	mark := r.transport.mark()

	res, err := r.uploadNew(ctx, probeDraftName, data)
	if err != nil {
		return fmt.Errorf("%w: upload %s over its leftover draft: %w", errProbeFailed, probeDraftName, err)
	}

	if !r.transport.since(mark, http.MethodPost, "/delete_multiple") {
		return fmt.Errorf("%w: uploaded %s without deleting a leftover draft, so one may remain",
			errProbeFailed, probeDraftName)
	}

	return r.printf("the second upload of %s deleted its leftover draft first\n", res.Node.Name)
}

// checkDraftRevisionConflict leaves a draft revision on the tiny file,
// uploads a new file with the same name to see which IDs Proton reports in
// the conflict, and then uploads a revision, which must delete the leftover
// draft revision first.
func (r *probeRun) checkDraftRevisionConflict(ctx context.Context, tiny *upload.Result, data []byte) error {

	r.transport.armCut(isCreateRevision)
	_, err := r.uploadRevision(ctx, tiny.Node.ID, probeTinyName, data)
	cuts := r.transport.disarmCut()

	if err == nil || cuts == 0 {
		return fmt.Errorf("%w: leave a draft revision on %s: the upload didn't stop after the create: %w",
			errProbeFailed, probeTinyName, err)
	}

	err = r.printf("left a draft revision on %s by stopping %d requests after the create\n", probeTinyName, cuts)
	if err != nil {
		return err
	}

	if reportErr := r.reportDraftRevisionConflict(ctx, data); reportErr != nil {
		return reportErr
	}

	mark := r.transport.mark()

	res, err := r.uploadRevision(ctx, tiny.Node.ID, probeTinyName, data)
	if err != nil {
		return fmt.Errorf("%w: upload a revision of %s over its leftover draft revision: %w",
			errProbeFailed, probeTinyName, err)
	}

	if !r.transport.since(mark, http.MethodDelete, "/revisions/") {
		return fmt.Errorf("%w: uploaded a revision of %s without deleting the leftover draft revision, "+
			"so it may remain", errProbeFailed, probeTinyName)
	}

	return r.printf("the revision of %s deleted its leftover draft revision first\n", res.Node.Name)
}

// reportDraftRevisionConflict uploads a new file named like the tiny file,
// which has an active revision and a draft revision, and prints the IDs in
// the conflict. When ConflictDraftRevisionID is set too, the SDK's
// leftover-draft cleanup would delete the whole file.
func (r *probeRun) reportDraftRevisionConflict(ctx context.Context, data []byte) error {

	_, err := r.uploadNew(ctx, probeTinyName, data)
	if err == nil {
		return fmt.Errorf("%w: a new %s was uploaded over a file with an active revision and a draft revision, "+
			"so the leftover-draft cleanup deleted the existing file", errProbeFailed, probeTinyName)
	}

	ce, ok := errors.AsType[*api.ConflictError](err)
	if !ok {
		return fmt.Errorf("%w: upload a new %s: want a 2500 conflict: %w", errProbeFailed, probeTinyName, err)
	}

	err = r.printf("got 2500 for a new %s during its draft revision: ConflictLinkID %s, ConflictRevisionID %s, "+
		"ConflictDraftRevisionID %s, ConflictDraftClientUID %s\n", probeTinyName, orNone(ce.ExistingID),
		orNone(ce.ActiveRevisionID), orNone(ce.DraftRevisionID), orNone(ce.DraftClientUID))
	if err != nil {
		return err
	}

	if ce.DraftRevisionID == "" {
		return r.printf("ConflictDraftRevisionID was empty, " +
			"so the SDK's leftover-draft cleanup leaves this file alone\n")
	}

	return r.printf("ConflictDraftRevisionID was set on a file with an active revision, " +
		"so the SDK's leftover-draft cleanup would delete the whole file\n")
}

// reportHeaders prints the Retry-After and x-pm-drive-requirements values
// seen during the run.
func (r *probeRun) reportHeaders() error {

	retryAfter, requirements := r.transport.headers()

	seen := noneSeen
	if len(retryAfter) > 0 {
		seen = strings.Join(retryAfter, ", ")
	}

	if err := r.printf("saw Retry-After: %s\n", seen); err != nil {
		return err
	}

	return r.printf("saw x-pm-drive-requirements: %s\n", orNone(requirements))
}

// reportFiles prints the files left in the run folder, for checking with
// the official proton-drive CLI and the web app.
func (r *probeRun) reportFiles() error {

	if err := r.printf("passed all checks; these files are in %s:\n", r.folderPath); err != nil {
		return err
	}

	for i := range r.files {
		f := &r.files[i]
		if err := r.printf("  %-12s %9d bytes  SHA-1 %s\n", f.Node.Name, f.Size, f.SHA1); err != nil {
			return err
		}
	}

	return nil
}

// uploadNew writes data to a local file and uploads it as a new file named
// name in the run folder, printing and recording the result.
func (r *probeRun) uploadNew(ctx context.Context, name string, data []byte) (upload.Result, error) {

	f, err := r.writeLocal(name, data)
	if err != nil {
		return upload.Result{}, err
	}

	defer closeQuietly(f)

	res, err := r.upload.Upload(ctx, r.folderID, name, f, nil)
	if err != nil {
		return upload.Result{}, fmt.Errorf("upload %s: %w", name, err)
	}

	err = r.uploaded("uploaded", &res)

	return res, err
}

// uploadRevision writes data to a local file and uploads it as a new
// revision of fileID, printing and recording the result.
func (r *probeRun) uploadRevision(ctx context.Context, fileID, name string, data []byte) (upload.Result, error) {

	f, err := r.writeLocal(name, data)
	if err != nil {
		return upload.Result{}, err
	}

	defer closeQuietly(f)

	res, err := r.upload.UploadRevision(ctx, fileID, f, nil)
	if err != nil {
		return upload.Result{}, fmt.Errorf("upload a revision of %s: %w", name, err)
	}

	err = r.uploaded("uploaded a revision of", &res)

	return res, err
}

// uploaded records res as the latest result for its file and prints it
// after verb.
func (r *probeRun) uploaded(verb string, res *upload.Result) error {

	replaced := false
	for i := range r.files {
		if r.files[i].Node.ID == res.Node.ID {
			r.files[i] = *res
			replaced = true
		}
	}

	if !replaced {
		r.files = append(r.files, *res)
	}

	blocks := "blocks"
	if res.Blocks == 1 {
		blocks = "block"
	}

	return r.printf("%s %s: %d bytes in %d %s, SHA-1 %s, revision %s\n",
		verb, res.Node.Name, res.Size, res.Blocks, blocks, res.SHA1, res.RevisionID)
}

// writeLocal writes data to name in the local directory and opens it for
// reading.
func (r *probeRun) writeLocal(name string, data []byte) (*os.File, error) {

	p := filepath.Join(r.localDir, name)
	if err := os.WriteFile(p, data, localFilePerm); err != nil {
		return nil, fmt.Errorf("write local %s: %w", name, err)
	}

	//nolint:gosec // G304: p is in the probe's own temporary directory
	f, err := os.Open(p)
	if err != nil {
		return nil, fmt.Errorf("open local %s: %w", name, err)
	}

	return f, nil
}

// printf writes one report line to r.out.
func (r *probeRun) printf(format string, args ...any) error {

	if _, err := fmt.Fprintf(r.out, format, args...); err != nil {
		return fmt.Errorf("write report: %w", err)
	}

	return nil
}

// isCreateFile reports whether a request creates a draft file.
func isCreateFile(method, p string) bool {
	return method == http.MethodPost && strings.HasSuffix(p, "/files")
}

// isCreateRevision reports whether a request creates a draft revision.
func isCreateRevision(method, p string) bool {
	return method == http.MethodPost && strings.HasSuffix(p, "/revisions")
}

// orNone returns s, or [noneSeen] when s is empty.
func orNone(s string) string {

	if s == "" {
		return noneSeen
	}

	return s
}

// closeQuietly closes a file that was only read.
func closeQuietly(f *os.File) {
	//nolint:errcheck,gosec // G104: a read-only file has nothing to flush, so Close can't lose data
	f.Close()
}
